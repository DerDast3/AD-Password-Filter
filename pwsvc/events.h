#ifndef ADPASS_EVENTS_H
#define ADPASS_EVENTS_H

#include <windows.h>

void adp_events_init(void);
void adp_events_log(WORD type, DWORD event_id, const wchar_t *a, const wchar_t *b, const wchar_t *c);
void adp_events_shutdown(void);

#endif
