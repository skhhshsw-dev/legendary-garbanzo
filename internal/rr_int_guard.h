/* rr_int_guard.h - Runtime integrity monitor for the mapped internal DLL.
 * Threadless design: rr_guard_tick() is called from the game timer and runs
 * one lightweight check per call. No background threads, no conflicts. */
#ifndef RR_INT_GUARD_H
#define RR_INT_GUARD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Call once from DLL attach. base = HMODULE of the mapped image. */
void rr_guard_init(void* base);

/* Call periodically from the game tick timer (~every 100ms).
 * Internally paces itself — returns immediately most calls,
 * runs one check every ~10s. */
void rr_guard_tick(void);

/* Non-zero after the guard issues a kill (V3 lockout). */
int rr_guard_killed(void);

/* Current punishment tier: 0 = clean, 1 = V1, 2 = V2, 3 = V3. */
int rr_guard_tier(void);

/* Current noise magnitude for position degradation.
 * 0.0 = clean. Game tick applies this as jitter to snapshot positions.
 * Ramps up over time after detection. */
float rr_guard_noise(void);

/* Bitfield of what the guard has flagged since init. */
#define RR_GUARD_DBG       (1u << 0)   /* debugger detected            */
#define RR_GUARD_CRC       (1u << 1)   /* .text CRC mismatch           */
#define RR_GUARD_MOD       (1u << 2)   /* analysis tool module found    */
#define RR_GUARD_TIME      (1u << 3)   /* timing anomaly               */
#define RR_GUARD_SRVKILL   (1u << 4)   /* server ordered kill           */
#define RR_GUARD_HWBP      (1u << 5)   /* hardware breakpoint set       */

/* Update live match state & player count for periodic server telemetry. */
void rr_guard_set_game_info(int in_match, int players);
void rr_guard_set_session_token(uint64_t token, uint64_t expected);
void rr_guard_set_session_expiry(int64_t expiry_unix);
void rr_guard_hide_thread(void);
int rr_guard_watchdog_ok(void);

uint32_t rr_guard_flags(void);

/* Returns the C2 server URL the guard resolved, or "" if not yet available. */
const char* rr_guard_get_url(void);

#ifdef __cplusplus
}
#endif

#endif /* RR_INT_GUARD_H */
