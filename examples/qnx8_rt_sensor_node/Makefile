# QNX SDP 8.0 Recursive Makefile for Real-Time IMU Sensor Node
ifndef QCONFIG
QCONFIG=qconfig.mk
endif
include $(QCONFIG)

CC = qcc -Vgcc_ntoaarch64le
CXX = q++ -Vgcc_ntoaarch64le
CFLAGS += -O2 -Wall -Wextra -D_QNX_SOURCE
LDFLAGS += -lslog2

NAME = rt_sensor_node
SRCS = sensor_node.c
OBJS = $(SRCS:.c=.o)

all: $(NAME)

$(NAME): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

clean:
	rm -f $(OBJS) $(NAME)

include $(MKFILES_ROOT)/qtargets.mk
