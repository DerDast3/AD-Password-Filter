#ifndef ADPASS_PIPECLIENT_H
#define ADPASS_PIPECLIENT_H

#include <stdint.h>

#define ADP_PIPE_ERR_IO_TIMEOUT 0x40000001u

int adp_pipe_call(const uint8_t *frame, uint32_t frame_len, uint32_t *verdict, uint32_t *err_out);

#endif
