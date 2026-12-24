#include "./BSP/AUDIO/spk_stream.h"
#include "./BSP/AUDIO/audio.h"
#include "./SYSTEM/delay/delay.h"
#include <string.h>

extern I2S_HandleTypeDef g_i2s_spk_handle;
extern DMA_HandleTypeDef g_dma_spk_handle;
extern uint16_t g_spk_buf[SPK_SAMPLES];

static uint8_t * volatile s_ring;
static volatile uint16_t s_size;
static volatile uint16_t s_mask;
static volatile uint16_t s_capacity;
static volatile uint16_t s_head;
static volatile uint16_t s_tail;
static volatile uint16_t s_consumed;
static volatile uint32_t s_dropped;
static volatile uint32_t s_underruns;
static volatile uint8_t s_running;

static const int16_t s_cue_sine16[16] = {
    0, 3827, 7071, 9239, 10000, 9239, 7071, 3827,
    0, -3827, -7071, -9239, -10000, -9239, -7071, -3827
};

/* Blocking ~3*32ms cue.  Use 1000Hz start (phase step=2 table entries) and
 * 500Hz stop (step=1); integer cycles per 32ms buffer avoid seam clicks.
 * Amplitude 8000 (~-12dBFS) is deliberately softer than TTS volume100. */
void spk_cue_tone(uint16_t freq_hz, uint16_t duration_ms)
{
    uint16_t n, idx = 0u;
    uint16_t step = (freq_hz >= 1000u) ? 2u : 1u;
    if (s_running) return;
    for (n = 0u; n < (SPK_SAMPLES / 2u); n++)
    {
        int16_t v = (int16_t)(((int32_t)s_cue_sine16[idx] * 8000) / 10000);
        g_spk_buf[n * 2u] = (uint16_t)v;
        g_spk_buf[n * 2u + 1u] = (uint16_t)v;
        idx = (uint16_t)((idx + step) & 15u);
    }
    HAL_GPIO_WritePin(SPK_SHTD_PORT, SPK_SHTD_PIN, GPIO_PIN_SET);
    HAL_NVIC_SetPriority(SPK_DMA_IRQn, 2, 0);
    HAL_NVIC_EnableIRQ(SPK_DMA_IRQn);
    if (HAL_I2S_Transmit_DMA(&g_i2s_spk_handle, g_spk_buf, SPK_SAMPLES) == HAL_OK)
        delay_ms(duration_ms);
    HAL_I2S_DMAStop(&g_i2s_spk_handle);
    HAL_GPIO_WritePin(SPK_SHTD_PORT, SPK_SHTD_PIN, GPIO_PIN_RESET);
    memset(g_spk_buf, 0, sizeof(g_spk_buf));
}

static void dma_refill_half(uint16_t start)
{
    uint16_t i;
    uint16_t h;
    uint16_t underrun = 0u;
    /* I2S_DATAFORMAT_16B on the F1 sends a 32-bit stereo channel frame for
     * every 16-bit mono sample: halfword 0 = Left, halfword 1 = Right.
     * The MAX98357A is fed mono PCM, so duplicate each sample into BOTH
     * slots.  A DMA half (256 halfwords) therefore carries 128 real samples
     * = 16 ms at the M4 TTS playback rate of 8 kHz.  At the original 16 kHz
     * trial a half was 8 ms.  Filling each halfword with a *different* PCM sample
     * split the signal across channels: it played an octave high when one
     * channel was selected, demanded 64 KB/s from a 32 KB/s stream (hence
     * underruns=685), and stretched/chopped the answer while zeros filled
     * the starved slots. */
    for (i = 0u; i < (SPK_SAMPLES / 4u); i++)
    {
        uint16_t sample = 0u;
        h = s_head;                              /* main publishes head after writing bytes */
        if (s_tail != h)
        {
            uint8_t lo = s_ring[s_tail];
            uint16_t t = (uint16_t)((s_tail + 1u) & s_mask);
            uint8_t hi = s_ring[t];
            sample = (uint16_t)((uint16_t)lo | ((uint16_t)hi << 8));
            s_tail = (uint16_t)((t + 1u) & s_mask);
            s_consumed = (uint16_t)(s_consumed + 2u);
        }
        else
        {
            underrun++;
        }
        g_spk_buf[start + i * 2u] = sample;
        g_spk_buf[start + i * 2u + 1u] = sample;
    }
    if (underrun != 0u) s_underruns++;
}

uint16_t spk_stream_init(uint8_t *ring, uint16_t size)
{
    if (ring == 0 || size < 1024u || (size & (uint16_t)(size - 1u)) != 0u) return 0u;
    s_running = 0u;
    s_ring = ring;
    s_size = size;
    s_mask = (uint16_t)(size - 1u);
    /* Advertise 512 B less than the physical ring.  The main-loop write and
     * the DMA ISR advance head/tail concurrently; this safety margin ensures
     * a stale free-space snapshot can never make us accept bytes that the
     * credit accounting did not cover.  At M4's 8 kHz/16-bit mono TTS,
     * 4096 -> 3584 B = 224 ms. */
    s_capacity = (uint16_t)(size - 512u);
    s_head = 0u;
    s_tail = 0u;
    s_consumed = 0u;
    s_dropped = 0u;
    s_underruns = 0u;
    memset(g_spk_buf, 0, sizeof(g_spk_buf));
    return s_capacity;
}

void spk_stream_start(void)
{
    if (s_running || s_ring == 0) return;
    s_running = 1u;
    memset(g_spk_buf, 0, sizeof(g_spk_buf));
    /* Preload both halves so the first audible samples need not wait 32 ms. */
    dma_refill_half(0u);
    dma_refill_half((uint16_t)(SPK_SAMPLES / 2u));
    HAL_GPIO_WritePin(SPK_SHTD_PORT, SPK_SHTD_PIN, GPIO_PIN_SET);
    HAL_NVIC_SetPriority(SPK_DMA_IRQn, 2, 0);
    HAL_NVIC_EnableIRQ(SPK_DMA_IRQn);
    if (HAL_I2S_Transmit_DMA(&g_i2s_spk_handle, g_spk_buf, SPK_SAMPLES) != HAL_OK)
    {
        s_running = 0u;
        HAL_GPIO_WritePin(SPK_SHTD_PORT, SPK_SHTD_PIN, GPIO_PIN_RESET);
    }
}

uint16_t spk_stream_write(const uint8_t *pcm, uint16_t len)
{
    uint16_t used;
    uint16_t free_bytes;
    uint16_t first;
    if (s_ring == 0 || pcm == 0 || len == 0u) return 0u;
    if (len & 1u) len--;                         /* signed 16-bit samples are whole pairs */
    used = (uint16_t)((uint16_t)(s_head - s_tail) & s_mask);
    if (used >= s_capacity) free_bytes = 0u;
    else free_bytes = (uint16_t)(s_capacity - used);
    if (len > free_bytes)
    {
        s_dropped += (uint32_t)(len - free_bytes);
        len = free_bytes;
    }
    if (len == 0u) return 0u;
    first = (uint16_t)(s_size - s_head);
    if (first > len) first = len;
    memcpy(&s_ring[s_head], pcm, first);
    if (len > first) memcpy(&s_ring[0], pcm + first, (uint16_t)(len - first));
    __DMB();
    s_head = (uint16_t)((s_head + len) & s_mask);
    return len;
}

uint16_t spk_stream_queued(void)
{
    return (uint16_t)((uint16_t)(s_head - s_tail) & s_mask);
}

uint16_t spk_stream_take_consumed(void)
{
    /* The DMA half-complete ISR increments s_consumed concurrently.  Read and
     * clear atomically or a credit of one half-buffer could be lost, making
     * the gateway think the ring is full and stall mid-answer. */
    uint32_t primask = __get_PRIMASK();
    uint16_t n;
    __disable_irq();
    n = s_consumed;
    s_consumed = 0u;
    if (primask == 0u) __enable_irq();
    return n;
}

uint32_t spk_stream_dropped(void) { return s_dropped; }
uint32_t spk_stream_underruns(void) { return s_underruns; }
uint8_t spk_stream_running(void) { return s_running; }

void spk_stream_stop(void)
{
    s_running = 0u;
    HAL_I2S_DMAStop(&g_i2s_spk_handle);
    HAL_GPIO_WritePin(SPK_SHTD_PORT, SPK_SHTD_PIN, GPIO_PIN_RESET);
    memset(g_spk_buf, 0, sizeof(g_spk_buf));
}

void HAL_I2S_TxHalfCpltCallback(I2S_HandleTypeDef *hi2s)
{
    if (hi2s == &g_i2s_spk_handle && s_running) dma_refill_half(0u);
}

void HAL_I2S_TxCpltCallback(I2S_HandleTypeDef *hi2s)
{
    if (hi2s == &g_i2s_spk_handle && s_running)
        dma_refill_half((uint16_t)(SPK_SAMPLES / 2u));
}

void SPK_DMA_IRQHandler(void)
{
    HAL_DMA_IRQHandler(&g_dma_spk_handle);
}
