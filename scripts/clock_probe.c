/* Read-only Linux clock evidence. modes is always zero. */
#include <sys/timex.h>
#include <time.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
static int64_t ns(clockid_t id) {
    struct timespec t;
    if (clock_gettime(id,&t)!=0) return -1;
    return (int64_t)t.tv_sec*1000000000+t.tv_nsec;
}
int main(void) {
    struct timex t; memset(&t,0,sizeof t);
    int64_t m0=ns(CLOCK_MONOTONIC);
    int64_t boot=ns(CLOCK_BOOTTIME),real=ns(CLOCK_REALTIME);
    int state=adjtimex(&t);
    int64_t m1=ns(CLOCK_MONOTONIC);
    if(m0<0||boot<0||real<0||m1<0||state<0) return 1;
    printf("{\"version\":1,\"modes\":%u,\"state\":%d,\"status\":%d,"
           "\"maxerror_us\":%ld,\"esterror_us\":%ld,\"precision_us\":%ld,"
           "\"tolerance_scaled_ppm\":%ld,\"m0\":%lld,\"m1\":%lld,"
           "\"boot_ns\":%lld,\"real_ns\":%lld}\n",
           t.modes,state,t.status,t.maxerror,t.esterror,t.precision,t.tolerance,
           (long long)m0,(long long)m1,(long long)boot,(long long)real);
    return 0;
}
