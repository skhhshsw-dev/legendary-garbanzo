/* rr_int_threads.c - rr_thread_start for the in-process build.
 *
 * Every job that used to call CreateThread now becomes a thread-pool work
 * item on the default pool. ntdll owns the worker threads, so no ETHREAD in
 * the process carries a Win32StartAddress pointing at the mapped image.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include "game/rr_threads.h"

typedef struct rr_job {
    rr_thread_proc proc;
    LPVOID arg;
    HANDLE done;
    PTP_WORK work;
} rr_job;

static VOID CALLBACK rr_job_run(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_WORK work) {
    CallbackMayRunLong(instance);
    rr_job* job = (rr_job*)context;
    job->proc(job->arg);
    CloseThreadpoolWork(work);
    SetEvent(job->done);
    CloseHandle(job->done);
    free(job);
}

HANDLE rr_thread_start(rr_thread_proc proc, LPVOID arg) {
    if (!proc) return NULL;

    rr_job* job = (rr_job*)calloc(1, sizeof(rr_job));
    if (!job) return NULL;

    job->proc = proc;
    job->arg = arg;
    job->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!job->done) {
        free(job);
        return NULL;
    }
    HANDLE completion = NULL;
    HANDLE self = GetCurrentProcess();
    if (!DuplicateHandle(self, job->done, self, &completion, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        CloseHandle(job->done);
        free(job);
        return NULL;
    }

    job->work = CreateThreadpoolWork(rr_job_run, job, NULL);
    if (!job->work) {
        CloseHandle(completion);
        CloseHandle(job->done);
        free(job);
        return NULL;
    }

    SubmitThreadpoolWork(job->work);
    return completion;
}

struct rr_timer {
    rr_timer_proc proc;
    LPVOID arg;
    PTP_TIMER timer;
    volatile LONG active;
};

static VOID CALLBACK rr_timer_cb(PTP_CALLBACK_INSTANCE instance, PVOID context, PTP_TIMER timer) {
    (void)timer;
    CallbackMayRunLong(instance);
    struct rr_timer* t = (struct rr_timer*)context;
    if (!t || !InterlockedCompareExchange(&t->active, 0, 0)) return;
    t->proc(t->arg);
}

RR_TIMER rr_timer_start(rr_timer_proc proc, LPVOID arg, DWORD delay_ms, DWORD period_ms) {
    if (!proc) return NULL;
    struct rr_timer* t = (struct rr_timer*)calloc(1, sizeof(struct rr_timer));
    if (!t) return NULL;
    t->proc = proc;
    t->arg = arg;
    t->active = 1;
    t->timer = CreateThreadpoolTimer(rr_timer_cb, t, NULL);
    if (!t->timer) {
        free(t);
        return NULL;
    }
    rr_timer_set(t, delay_ms, period_ms);
    return t;
}

void rr_timer_set(RR_TIMER t, DWORD delay_ms, DWORD period_ms) {
    if (!t || !t->timer) return;
    if (delay_ms == 0 && period_ms == 0 && !InterlockedCompareExchange(&t->active, 0, 0)) {
        SetThreadpoolTimer(t->timer, NULL, 0, 0);
        return;
    }
    if (period_ms == 0 && delay_ms == 0xFFFFFFFFu) {
        InterlockedExchange(&t->active, 0);
        SetThreadpoolTimer(t->timer, NULL, 0, 0);
        return;
    }
    FILETIME ft;
    LONGLONG due = -(LONGLONG)(delay_ms ? delay_ms : 1) * 10000LL;
    ft.dwLowDateTime = (DWORD)(due & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)((ULONGLONG)due >> 32);
    SetThreadpoolTimer(t->timer, &ft, period_ms, period_ms >= 20 ? 4 : 0);
}

void rr_timer_stop(RR_TIMER t) {
    if (!t) return;
    InterlockedExchange(&t->active, 0);
    if (t->timer) {
        SetThreadpoolTimer(t->timer, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(t->timer, TRUE);
        CloseThreadpoolTimer(t->timer);
        t->timer = NULL;
    }
    free(t);
}
