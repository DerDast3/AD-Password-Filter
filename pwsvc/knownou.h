#ifndef ADPASS_KNOWNOU_H
#define ADPASS_KNOWNOU_H

void ou_init(void);
int ou_maybe_reload(void);
int ou_resolve(const char *name, const char **guid_out);

#endif
