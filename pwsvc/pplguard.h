#ifndef ADPASS_PPLGUARD_H
#define ADPASS_PPLGUARD_H

typedef enum {
    ADP_PPL_OFF = 0,
    ADP_PPL_ON_CONFIGURED,
    ADP_PPL_ON_LIVE,
    ADP_PPL_ON_DEFAULT
} ADP_PPL_STATE;

int ppl_guard_should_stop(void);
ADP_PPL_STATE ppl_attach_state(DWORD *ppl_value);

#endif
