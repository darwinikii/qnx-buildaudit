/*
 * QNX Neutrino 8.0 Deterministic Real-Time Sensor Node
 * Demonstrates native Neutrino Channel/Pulse IPC, slog2 logging,
 * and zero-allocation CLOCK_MONOTONIC control loop.
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>

#define PULSE_CODE_TICK _PULSE_CODE_MINAVAIL
#define SAMPLE_RING_LEN 256

typedef struct {
 uint64_t timestamp_ns;
 int32_t accel_mg[3];
} imu_frame_t;

static imu_frame_t g_ring[SAMPLE_RING_LEN];

int main(void) {
 slog2_buffer_set_config_t buf_cfg = {0};
 slog2_buffer_t log_handle = NULL;
 buf_cfg.buffer_set_name = "rt_sensor_node";
 buf_cfg.num_buffers = 1;
 buf_cfg.buffer_config[0].buffer_name = "telemetry";
 buf_cfg.buffer_config[0].num_pages = 4;

 if (slog2_register(&buf_cfg, &log_handle, 0) == -1) {
 return EXIT_FAILURE;
 }

 procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PRIORITY, PROCMGR_AID_EOL);

 int chid = ChannelCreate(_NTO_CHF_DISCONNECT);
 if (chid == -1) {
 slog2f(log_handle, 0, SLOG2_ERROR, "ChannelCreate failed: %d", errno);
 return EXIT_FAILURE;
 }

 int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
 if (coid == -1) {
 ChannelDestroy(chid);
 return EXIT_FAILURE;
 }

 struct sigevent ev;
 SIGEV_PULSE_INIT(&ev, coid, 21, PULSE_CODE_TICK, 0);

 timer_t timer_id;
 if (timer_create(CLOCK_MONOTONIC, &ev, &timer_id) == -1) {
 ConnectDetach(coid);
 ChannelDestroy(chid);
 return EXIT_FAILURE;
 }

 struct itimerspec its = {
 .it_value = {.tv_sec = 0, .tv_nsec = 1000000L},
 .it_interval = {.tv_sec = 0, .tv_nsec = 1000000L},
 };
 timer_settime(timer_id, 0, &its, NULL);

 slog2f(log_handle, 0, SLOG2_INFO, "QNX 8.0 1kHz RT loop started on chid=%d", chid);

 size_t idx = 0;
 struct _pulse pulse;

 // @rt-critical: 1 kHz deterministic IMU ingestion loop (zero heap / zero stdio)
 while (idx < SAMPLE_RING_LEN) {
 int rcvid = MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL);
 if (rcvid == 0 && pulse.code == PULSE_CODE_TICK) {
 g_ring[idx].timestamp_ns = ClockCycles();
 g_ring[idx].accel_mg[0] = (int32_t)(idx * 2);
 g_ring[idx].accel_mg[1] = -14;
 g_ring[idx].accel_mg[2] = 981;
 idx++;
 }
 }

 slog2f(log_handle, 0, SLOG2_INFO, "Captured %zu deterministic frames", idx);
 timer_delete(timer_id);
 ConnectDetach(coid);
 ChannelDestroy(chid);
 return EXIT_SUCCESS;
}
