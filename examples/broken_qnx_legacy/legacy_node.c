#include <sys/epoll.h>
#include <stdlib.h>
#include <stdio.h>

void loop(void) {
 int ep = epoll_create1(0);
 // @rt-critical
 while (ep >= 0) {
 void *buf = malloc(128);
 printf("tick
");
 free(buf);
 break;
 }
}
