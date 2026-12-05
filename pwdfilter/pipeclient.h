#ifndef ADPASS_PIPECLIENT_H
#define ADPASS_PIPECLIENT_H

#include <stdint.h>

int adp_pipe_call(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict);

#endif
