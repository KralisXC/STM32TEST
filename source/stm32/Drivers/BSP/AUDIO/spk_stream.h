/**
 * spk_stream.h - M4 streaming PCM playback into the existing MAX98357A/I2S2 path.
 *
 * The caller owns the PCM byte ring (M4 reuses the 4 KB LLM request buffer
 * after the answer is complete).  DMA1 channel 5 runs circularly over the
 * existing 512-halfword I2S buffer.  F1 16-bit I2S is a 32-bit stereo frame,
 * so each mono PCM sample is duplicated to L+R; a half buffer therefore
 * consumes 128 mono samples (256 bytes = 16 ms at the M4 TTS rate 8 kHz).  Half/full
 * callbacks refill from the ring, zero-filling on underrun.  Consumed byte
 * counts are returned so the caller can grant matching AUDIO_DOWN_CREDIT.
 */
#ifndef __SPK_STREAM_H
#define __SPK_STREAM_H

#include <stdint.h>

/* ring must be power-of-two bytes (>=1024); returns advertised byte capacity
 * (size-512, a conservative even window for producer/ISR concurrency), or 0. */
uint16_t spk_stream_init(uint8_t *ring, uint16_t size);

void     spk_stream_start(void);       /* enable PA1 and start circular DMA */
uint16_t spk_stream_write(const uint8_t *pcm, uint16_t len); /* returns accepted bytes */
uint16_t spk_stream_queued(void);      /* bytes in the software ring not yet copied to DMA */
uint16_t spk_stream_take_consumed(void); /* bytes copied to DMA since previous call */
uint32_t spk_stream_dropped(void);     /* bytes rejected because software ring was full */
uint32_t spk_stream_underruns(void);   /* half-buffer refills that needed zero padding */
uint8_t  spk_stream_running(void);
void     spk_stream_stop(void);        /* stop DMA and disable amplifier */

/* M6 short blocking local cue tone (8 kHz mono generated into both stereo
 * slots).  Only for ASR ready/released when TTS playback is idle. */
void     spk_cue_tone(uint16_t freq_hz, uint16_t duration_ms);

#endif
