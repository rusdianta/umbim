/*
 * umbim
 * Copyright (C) 2014 John Crispin <blogic@openwrt.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#include <linux/usb/cdc-wdm.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <libubox/uloop.h>

#include "mbim.h"


#ifdef LIBQMI_MBIM_PROXY
#include <sys/socket.h>
#include <sys/un.h>
#include "data/mbim-service-proxy-control.h"

uint8_t proxy_control[16] = { 0x83, 0x8c, 0xf7, 0xfb, 0x8d, 0x0d, 0x4d, 0x7f, 0x87, 0x1e, 0xd7, 0x1d, 0xbe, 0xfb, 0xb3, 0x9b };

/*
 * The MBIM proxy uses SOCK_STREAM, so a single read() is not
 * guaranteed to contain exactly one MBIM message.
 *
 * Keep enough room for multiple messages so that a single read()
 * containing more than one message can be handled correctly.
 */
#define MBIM_PROXY_BUFSIZE 512
#define MBIM_PROXY_RX_SIZE (MBIM_PROXY_BUFSIZE * 2)

static uint8_t proxy_rx_buffer[MBIM_PROXY_RX_SIZE];
static size_t proxy_rx_len;
#endif

size_t mbim_bufsize = 0;
uint8_t *mbim_buffer = NULL;
static struct uloop_fd mbim_fd = {
	.fd = -1,
};
static uint32_t expected, expected_transaction;
int no_close;

static void mbim_msg_tout_cb(struct uloop_timeout *t)
{
	fprintf(stderr, "ERROR: mbim message timeout\n");
	mbim_end();
}

static struct uloop_timeout tout = {
	.cb = mbim_msg_tout_cb,
};

int
mbim_send(void)
{
	struct mbim_message_header *hdr = (struct mbim_message_header *) mbim_buffer;
	size_t len, written = 0, i;
	ssize_t ret;

	if (!mbim_buffer || mbim_bufsize < sizeof(*hdr)) {
		fprintf(stderr, "invalid MBIM buffer\n");
		mbim_end();
		return -1;
	}

	len = le32toh(hdr->length);

	if (len < sizeof(*hdr) || len > mbim_bufsize) {
		fprintf(stderr, "invalid MBIM message length %zu\n", len);
		mbim_end();
		return -1;
	}

	if (verbose) {
		fprintf(stderr, "sending (%zu): ", len);

		for (i = 0; i < len; i++)
			printf("%02x ", mbim_buffer[i]);

		printf("\n");
		printf("  header_type: %04X\n", le32toh(hdr->type));
		printf("  header_length: %04X\n", le32toh(hdr->length));
		printf("  header_transaction: %04X\n", le32toh(hdr->transaction_id));
	}

	while (written < len) {
		ret = write(mbim_fd.fd, mbim_buffer + written, len - written);

		if (ret < 0) {
			if (errno == EINTR)
				continue;

			perror("writing data failed: ");
			mbim_end();
			return -1;
		}

		if (ret == 0) {
			fprintf(stderr,
				"writing data failed: write returned 0\n");
			mbim_end();
			return -1;
		}

		written += (size_t)ret;
	}

	expected = le32toh(hdr->type) | 0x80000000;
	expected_transaction = le32toh(hdr->transaction_id);
	uloop_timeout_set(&tout, 15000);

	return 0;
}

/*
 * Process one complete MBIM message.
 *
 * mbim_buffer must contain one complete message whose length has
 * already been validated by the caller.
 */
static void
mbim_process_message(void)
{
	struct mbim_message_header *hdr = (struct mbim_message_header *) mbim_buffer;
	struct command_done_message *msg = (struct command_done_message *) (hdr + 1);
	uint32_t type = le32toh(hdr->type);
	uint32_t transaction = le32toh(hdr->transaction_id);
	size_t msg_len, payload_len;
	int i;

	msg_len = le32toh(hdr->length);

	if (msg_len < sizeof(struct mbim_message_header) || msg_len > mbim_bufsize) {
		fprintf(stderr,	"invalid MBIM message length: %zu\n", msg_len);
		mbim_end();
		return;
	}

	if (verbose) {
		printf("reading (%zu): ", msg_len);

		for (i = 0; i < (int)msg_len; i++)
			printf("%02x ", mbim_buffer[i]);

		printf("\n");
		printf("  header_type: %04X\n", type);
		printf("  header_length: %04X\n", le32toh(hdr->length));
		printf("  header_transaction: %04X\n", transaction);
	}

	if (transaction != expected_transaction)
		return;

	if (type != expected && type != MBIM_MESSAGE_TYPE_FUNCTION_ERROR)
		return;

	if (type == expected)
		uloop_timeout_cancel(&tout);

	switch(type) {
	case MBIM_MESSAGE_TYPE_OPEN_DONE:
		if (msg_len < sizeof(struct mbim_open_done_message)) {
			fprintf(stderr, "invalid MBIM OPEN_DONE message length\n");
			mbim_end();
			return;
		}

		if (le32toh(((struct mbim_open_done_message *)mbim_buffer)->status_code)) {
			return_code = -le32toh(((struct mbim_open_done_message *)mbim_buffer)->status_code);
			mbim_end();
			return;
		}

		if (current_handler->request() < 0)
			mbim_send_close_msg();
		break;
	case MBIM_MESSAGE_TYPE_COMMAND_DONE:
		if (msg_len < sizeof(struct mbim_message_header) + sizeof(struct command_done_message)) {
			fprintf(stderr,	"invalid MBIM COMMAND_DONE message length\n");
			mbim_end();
			return;
		}

		payload_len = msg_len - sizeof(struct mbim_message_header) - sizeof(struct command_done_message);

		if (le32toh(msg->buffer_length) > payload_len) {
			fprintf(stderr, "invalid MBIM COMMAND_DONE buffer length: %u\n", le32toh(msg->buffer_length));
			mbim_end();
			return;
		}

		if (verbose) {
			printf("  command_id: %04X\n", le32toh(msg->command_id));
			printf("  status_code: %04X\n", le32toh(msg->status_code));
		}
		if (le32toh(msg->status_code) && !le32toh(msg->buffer_length))
			return_code = -le32toh(msg->status_code);
#ifdef LIBQMI_MBIM_PROXY
		else if (le32toh(msg->command_id) == MBIM_CMD_PROXY_CONTROL_CONFIGURATION && !memcmp(msg->service_id, proxy_control, sizeof(proxy_control)))
			break;
#endif
		else
			return_code = current_handler->response(msg->buffer, le32toh(msg->buffer_length));
		if (return_code < 0)
			no_close = 0;
		mbim_send_close_msg();
		break;
	case MBIM_MESSAGE_TYPE_CLOSE_DONE:
		if (msg_len < sizeof(struct mbim_message_header) + sizeof(struct mbim_close_done_message)) {
			fprintf(stderr, "invalid MBIM CLOSE_DONE message length\n");
			mbim_end();
			return;
		}

		mbim_end();
		break;
	case MBIM_MESSAGE_TYPE_FUNCTION_ERROR:
		if (msg_len < sizeof(struct mbim_message_header) + sizeof(struct mbim_error_message)) {
			fprintf(stderr, "invalid MBIM FUNCTION_ERROR message length\n");
			mbim_end();
			return;
		}

		no_close = 0;
		mbim_send_close_msg();
		return_code = -1;
		break;
	}
}

/*
 * Receive one MBIM message from the normal CDC-WDM device.
 *
 * CDC-WDM is treated as message-oriented here, so the complete
 * message must be available in this read().
 */
static void
mbim_recv(struct uloop_fd *u, unsigned int events)
{
	ssize_t cnt;
	struct mbim_message_header *hdr;
	size_t msg_len;

	cnt = read(u->fd, mbim_buffer, mbim_bufsize);

	if (cnt < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;

		perror("failed to read() data: ");
		mbim_end();
		return;
	}

	if (cnt == 0) {
		fprintf(stderr, "MBIM device closed\n");
		mbim_end();
		return;
	}

	if (cnt < (ssize_t)sizeof(struct mbim_message_header)) {
		fprintf(stderr, "failed to read complete MBIM header\n");
		mbim_end();
		return;
	}

	hdr = (struct mbim_message_header *)mbim_buffer;
	msg_len = le32toh(hdr->length);

	if (msg_len < sizeof(struct mbim_message_header) || msg_len > mbim_bufsize || msg_len > (size_t)cnt) {
		fprintf(stderr, "invalid MBIM message length: %zu (received %zd)\n", msg_len, cnt);
		mbim_end();
		return;
	}

	mbim_process_message();
}

#ifdef LIBQMI_MBIM_PROXY

/*
 * Receive MBIM messages from the mbim-proxy SOCK_STREAM connection.
 *
 * Unlike CDC-WDM, SOCK_STREAM does not preserve message boundaries:
 *
 *   - one MBIM message may be split over multiple read() calls
 *   - multiple MBIM messages may be returned by one read()
 *
 * proxy_rx_buffer therefore accumulates bytes until one complete
 * MBIM message is available.
 */
static void
mbim_proxy_recv(struct uloop_fd *u, unsigned int events)
{
	ssize_t cnt;

	if (proxy_rx_len >= sizeof(proxy_rx_buffer)) {
		fprintf(stderr, "MBIM proxy receive buffer full\n");
		mbim_end();
		return;
	}

	cnt = read(u->fd, proxy_rx_buffer + proxy_rx_len, sizeof(proxy_rx_buffer) - proxy_rx_len);

	if (cnt < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;

		perror("failed to read() proxy data: ");
		mbim_end();
		return;
	}

	if (cnt == 0) {
		fprintf(stderr, "mbim-proxy connection closed\n");
		mbim_end();
		return;
	}

	proxy_rx_len += (size_t)cnt;

	for (;;) {
		struct mbim_message_header *hdr;
		size_t msg_len;

		if (proxy_rx_len < sizeof(struct mbim_message_header))
			return;

		hdr = (struct mbim_message_header *)proxy_rx_buffer;
		msg_len = le32toh(hdr->length);

		if (msg_len < sizeof(struct mbim_message_header) || msg_len > mbim_bufsize || msg_len > sizeof(proxy_rx_buffer)) {
			fprintf(stderr, "invalid MBIM proxy message length: %zu\n", msg_len);
			mbim_end();
			return;
		}

		if (proxy_rx_len < msg_len)
			return;

		memcpy(mbim_buffer, proxy_rx_buffer, msg_len);

		proxy_rx_len -= msg_len;

		if (proxy_rx_len)
			memmove(proxy_rx_buffer, proxy_rx_buffer + msg_len,	proxy_rx_len);

		mbim_process_message();

		if (mbim_fd.fd < 0)
			return;

		if (!proxy_rx_len)
			return;
	}
}

static int
mbim_send_proxy_msg(const char *path)
{
	struct mbim_proxy_control_configuration_s *p =
		(struct mbim_proxy_control_configuration_s *) mbim_setup_command_msg(proxy_control,
			MBIM_MESSAGE_COMMAND_TYPE_SET, MBIM_CMD_PROXY_CONTROL_CONFIGURATION,
			sizeof(struct mbim_proxy_control_configuration_s));

	if (!p)
		return -1;

	if (mbim_encode_string(&p->devicepath, (char *)path) < 0)
        return -1;

	p->timeout = htole32(30); // FIXME: hard coded timeout
	return mbim_send_command_msg();
}

void
mbim_proxy_open(const char *path)
{
	struct sockaddr_un addr = {
		.sun_family = AF_UNIX,
		.sun_path = "\0mbim-proxy"
	};
	int rc;

	/*
	 * The proxy is SOCK_STREAM, so use the stream-aware
	 * receive callback instead of the CDC-WDM callback.
	 */
	mbim_fd.cb = mbim_proxy_recv;

	mbim_fd.fd = socket(PF_UNIX, SOCK_STREAM, 0);
	if (mbim_fd.fd < 0) {
		perror("socket failed: ");
		exit(-1);
	}

	if (connect(mbim_fd.fd, (struct sockaddr *)&addr, 13)) {
		perror("failed to connect to mbim-proxy: ");

		close(mbim_fd.fd);
		mbim_fd.fd = -1;

		exit(-1);
	}

	mbim_bufsize = MBIM_PROXY_BUFSIZE;
	proxy_rx_len = 0;

	mbim_buffer = malloc(mbim_bufsize);
	if (!mbim_buffer) {
		perror("malloc failed: ");

		close(mbim_fd.fd);
		mbim_fd.fd = -1;
		mbim_bufsize = 0;

		exit(-1);
	}

	rc = uloop_fd_add(&mbim_fd, ULOOP_READ);
	if (rc < 0) {
		fprintf(stderr, "failed to register MBIM proxy fd\n");

		free(mbim_buffer);
		mbim_buffer = NULL;
		mbim_bufsize = 0;

		close(mbim_fd.fd);
		mbim_fd.fd = -1;

		exit(-1);
	}

	no_close = 1;

	if (mbim_send_proxy_msg(path) < 0)
		mbim_end();
}
#endif


void
mbim_open(const char *path)
{
	__u16 max;
	int rc;

	mbim_fd.cb = mbim_recv;

	mbim_fd.fd = open(path, O_RDWR);
	if (mbim_fd.fd < 0) {
		perror("open failed: ");
		exit(-1);
	}

	rc = ioctl(mbim_fd.fd, IOCTL_WDM_MAX_COMMAND, &max);
	if (!rc)
		mbim_bufsize = max;
	else
		mbim_bufsize = 512;

	mbim_buffer = malloc(mbim_bufsize);
	if (!mbim_buffer) {
		perror("malloc failed: ");

		close(mbim_fd.fd);
		mbim_fd.fd = -1;
		mbim_bufsize = 0;

		exit(-1);
	}

	rc = uloop_fd_add(&mbim_fd, ULOOP_READ);
	if (rc < 0) {
		fprintf(stderr, "failed to register MBIM fd\n");

		free(mbim_buffer);
		mbim_buffer = NULL;
		mbim_bufsize = 0;

		close(mbim_fd.fd);
		mbim_fd.fd = -1;

		exit(-1);
	}
}


void
mbim_end(void)
{
	uloop_timeout_cancel(&tout);

#ifdef LIBQMI_MBIM_PROXY
	proxy_rx_len = 0;
#endif

	no_close = 0;

	if (mbim_fd.registered)
		uloop_fd_delete(&mbim_fd);

	if (mbim_buffer) {
		free(mbim_buffer);
		mbim_buffer = NULL;
		mbim_bufsize = 0;
	}

	if (mbim_fd.fd >= 0) {
		close(mbim_fd.fd);
		mbim_fd.fd = -1;
	}

	uloop_end();
}
