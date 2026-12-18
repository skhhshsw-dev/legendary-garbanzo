#ifndef RR_STARTUP_H
#define RR_STARTUP_H

typedef void (*RR_STATUS_SINK)(const char* line);

void rr_status_open(void);
void rr_status_set_sink(RR_STATUS_SINK sink);
void rr_status(const char* format, ...);
int rr_startup_driver(void);

#endif
