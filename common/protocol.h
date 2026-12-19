#ifndef ADPASS_PROTOCOL_H
#define ADPASS_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define ADPASS_MAGIC 0x41445031u
#define ADPASS_VERSION 1u

#define ADPASS_MSG_VALIDATE 1u
#define ADPASS_MSG_STOP 2u

#define ADPASS_FLAG_SET_OPERATION 0x1u

#define ADPASS_VERDICT_REJECT 0u
#define ADPASS_VERDICT_ACCEPT 1u
#define ADPASS_VERDICT_BUSY 2u

#define ADPASS_HEADER_SIZE 32u
#define ADPASS_MAX_PAYLOAD (64u * 1024u)

#define ADPASS_CONNECT_TIMEOUT_MS 1000u
#define ADPASS_IO_TIMEOUT_MS 2000u

#define ADPASS_STOP_TOKEN_CHARS 64u

#define ADPASS_PIPE_NAME_W L"\\\\.\\pipe\\madeByDast\\ADpassSvc"
#define ADPASS_PIPE_NAME_A "\\\\.\\pipe\\madeByDast\\ADpassSvc"

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t msg_type;
    uint32_t flags;
    uint32_t account_len;
    uint32_t fullname_len;
    uint32_t pwd_len;
    uint32_t payload_len;
} adp_frame_header;

uint32_t adp_payload_len(uint32_t account_len, uint32_t fullname_len, uint32_t pwd_len);

int adp_frame_build(uint32_t msg_type, uint32_t flags, uint32_t account_len,
                    uint32_t fullname_len, uint32_t pwd_len, const uint8_t *payload,
                    uint32_t payload_len, uint8_t *out, uint32_t out_cap, uint32_t *out_len);

int adp_frame_parse(const uint8_t *buf, uint32_t len, adp_frame_header *hdr,
                    const uint8_t **payload, uint32_t *payload_len);
int adp_frame_header_check(const uint8_t *buf, uint32_t len, adp_frame_header *hdr);

int adp_payload_split(const uint8_t *payload, uint32_t payload_len,
                      uint32_t account_len, uint32_t fullname_len, uint32_t pwd_len,
                      uint16_t **out, uint16_t **account, uint16_t **fullname,
                      uint16_t **password);

#endif
