/*
 * FTP/FTPS IO engine
 *
 * IO engine to perform FTP and FTP-over-TLS transfers via libcurl-easy.
 * Each block becomes a separate object on the server (STOR/RETR), named
 * using the configured filename plus the block offset and length. TRIM
 * issues an FTP DELE for the corresponding object. Only passive-mode
 * data connections are used.
 *
 * Copyright (C) 2026 iXsystems, Inc.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License,
 * version 2 as published by the Free Software Foundation..
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public
 * License along with this program; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
 * Boston, MA 02110-1301, USA.
 */

#include <string.h>
#include <curl/curl.h>
#include "../fio.h"
#include "../optgroup.h"

enum {
	FIO_FTP_TLS_OFF		= 0,
	FIO_FTP_TLS_EXPLICIT	= 1,
	FIO_FTP_TLS_IMPLICIT	= 2,
	FIO_FTP_TLS_INSECURE	= 3,
};

struct ftp_data {
	CURL *curl;
};

struct ftp_options {
	void *pad;
	char *host;
	char *user;
	char *pass;
	unsigned int tls;
	unsigned int port;
	unsigned int verbose;
};

struct ftp_curl_stream {
	char *buf;
	size_t pos;
	size_t max;
};

static struct fio_option options[] = {
	{
		.name     = "ftp_host",
		.lname    = "ftp_host",
		.type     = FIO_OPT_STR_STORE,
		.help     = "FTP server hostname",
		.off1     = offsetof(struct ftp_options, host),
		.def      = "localhost",
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = "ftp_port",
		.lname    = "ftp_port",
		.type     = FIO_OPT_INT,
		.help     = "FTP server port (0 = scheme default: 21 for ftp, 990 for implicit ftps)",
		.off1     = offsetof(struct ftp_options, port),
		.def      = "0",
		.minval   = 0,
		.maxval   = 65535,
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = "ftp_user",
		.lname    = "ftp_user",
		.type     = FIO_OPT_STR_STORE,
		.help     = "FTP user name",
		.off1     = offsetof(struct ftp_options, user),
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = "ftp_pass",
		.lname    = "ftp_pass",
		.type     = FIO_OPT_STR_STORE,
		.help     = "FTP password",
		.off1     = offsetof(struct ftp_options, pass),
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = "tls",
		.lname    = "tls",
		.type     = FIO_OPT_STR,
		.help     = "Enable FTP over TLS",
		.off1     = offsetof(struct ftp_options, tls),
		.def      = "off",
		.posval = {
			  { .ival = "off",
			    .oval = FIO_FTP_TLS_OFF,
			    .help = "Plain FTP",
			  },
			  { .ival = "explicit",
			    .oval = FIO_FTP_TLS_EXPLICIT,
			    .help = "Explicit FTPS (AUTH TLS on the control connection)",
			  },
			  { .ival = "implicit",
			    .oval = FIO_FTP_TLS_IMPLICIT,
			    .help = "Implicit FTPS (TLS from the start, default port 990)",
			  },
			  { .ival = "insecure",
			    .oval = FIO_FTP_TLS_INSECURE,
			    .help = "Explicit FTPS without peer verification (testing only)",
			  },
		},
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = "ftp_verbose",
		.lname    = "FTP verbosity level",
		.type     = FIO_OPT_INT,
		.help     = "Increase FTP engine verbosity (1 = libcurl verbose)",
		.off1     = offsetof(struct ftp_options, verbose),
		.def      = "0",
		.category = FIO_OPT_C_ENGINE,
		.group    = FIO_OPT_G_FTP,
	},
	{
		.name     = NULL,
	},
};

static size_t _ftp_read(void *ptr, size_t size, size_t nmemb, void *stream)
{
	struct ftp_curl_stream *state = stream;
	size_t len = size * nmemb;

	if (!stream)
		return 0;
	if (len + state->pos > state->max)
		len = state->max - state->pos;
	memcpy(ptr, &state->buf[state->pos], len);
	state->pos += len;
	return len;
}

static size_t _ftp_write(void *ptr, size_t size, size_t nmemb, void *stream)
{
	struct ftp_curl_stream *state = stream;
	size_t len = size * nmemb;

	if (!stream)
		return len;
	if (state->pos + len > state->max)
		return 0;
	memcpy(&state->buf[state->pos], ptr, len);
	state->pos += len;
	return len;
}

static int _ftp_seek(void *stream, curl_off_t offset, int origin)
{
	struct ftp_curl_stream *state = stream;

	if (origin == SEEK_SET && offset >= 0 && (size_t)offset <= state->max) {
		state->pos = offset;
		return CURL_SEEKFUNC_OK;
	}
	return CURL_SEEKFUNC_FAIL;
}

static const char *_ftp_scheme(struct ftp_options *o)
{
	return (o->tls == FIO_FTP_TLS_IMPLICIT) ? "ftps" : "ftp";
}

static void _ftp_build_url(char *url, size_t urlsz, struct ftp_options *o,
			   const char *path)
{
	const char *scheme = _ftp_scheme(o);
	const char *sep = (path && path[0] == '/') ? "" : "/";

	if (o->port)
		snprintf(url, urlsz, "%s://%s:%u%s%s",
			 scheme, o->host, o->port, sep, path ? path : "");
	else
		snprintf(url, urlsz, "%s://%s%s%s",
			 scheme, o->host, sep, path ? path : "");
}

static enum fio_q_status _ftp_do_delete(struct thread_data *td,
					struct ftp_data *ftp,
					struct ftp_options *o,
					struct io_u *io_u,
					const char *path)
{
	struct curl_slist *slist = NULL;
	char dir_url[1408];
	char dele_cmd[768];
	char *path_copy;
	const char *base, *dir;
	char *slash;
	CURLcode res;
	long resp = 0;
	enum fio_q_status ret = FIO_Q_COMPLETED;

	path_copy = strdup(path);
	if (!path_copy) {
		io_u->error = ENOMEM;
		td_verror(td, io_u->error, "strdup");
		return FIO_Q_COMPLETED;
	}

	slash = strrchr(path_copy, '/');
	if (slash) {
		*(slash + 1) = '\0';
		dir = path_copy;
		base = path + (slash - path_copy) + 1;
	} else {
		dir = "/";
		base = path;
	}

	_ftp_build_url(dir_url, sizeof(dir_url), o, dir);
	snprintf(dele_cmd, sizeof(dele_cmd), "DELE %s", base);
	slist = curl_slist_append(slist, dele_cmd);

	curl_easy_setopt(ftp->curl, CURLOPT_URL, dir_url);
	curl_easy_setopt(ftp->curl, CURLOPT_QUOTE, slist);
	curl_easy_setopt(ftp->curl, CURLOPT_NOBODY, 1L);
	curl_easy_setopt(ftp->curl, CURLOPT_UPLOAD, 0L);
	curl_easy_setopt(ftp->curl, CURLOPT_READDATA, NULL);
	curl_easy_setopt(ftp->curl, CURLOPT_WRITEDATA, NULL);

	res = curl_easy_perform(ftp->curl);
	curl_easy_getinfo(ftp->curl, CURLINFO_RESPONSE_CODE, &resp);

	/* clear quote list and NOBODY before next op on this handle */
	curl_easy_setopt(ftp->curl, CURLOPT_QUOTE, NULL);
	curl_easy_setopt(ftp->curl, CURLOPT_NOBODY, 0L);
	curl_slist_free_all(slist);
	free(path_copy);

	/* 250 = file action OK; treat 550 (not found) as success for trim */
	if (res == CURLE_OK || res == CURLE_QUOTE_ERROR) {
		if (resp == 250 || resp == 550)
			return ret;
	}

	log_err("fio: FTP DELE failed (curl=%d, resp=%ld)\n", res, resp);
	io_u->error = EIO;
	td_verror(td, io_u->error, "ftp delete");
	return ret;
}

static enum fio_q_status fio_ftp_queue(struct thread_data *td,
				       struct io_u *io_u)
{
	struct ftp_data *ftp = td->io_ops_data;
	struct ftp_options *o = td->eo;
	struct ftp_curl_stream stream;
	char object_path[640];
	char url[1536];
	CURLcode res;
	long resp = 0;

	fio_ro_check(td, io_u);

	snprintf(object_path, sizeof(object_path), "%s_%llu_%llu",
		 io_u->file->file_name,
		 (unsigned long long)io_u->offset,
		 (unsigned long long)io_u->xfer_buflen);

	if (io_u->ddir == DDIR_TRIM)
		return _ftp_do_delete(td, ftp, o, io_u, object_path);

	memset(&stream, 0, sizeof(stream));
	stream.buf = io_u->xfer_buf;
	stream.max = io_u->xfer_buflen;

	_ftp_build_url(url, sizeof(url), o, object_path);
	curl_easy_setopt(ftp->curl, CURLOPT_URL, url);

	if (io_u->ddir == DDIR_WRITE) {
		curl_easy_setopt(ftp->curl, CURLOPT_UPLOAD, 1L);
		curl_easy_setopt(ftp->curl, CURLOPT_READDATA, &stream);
		curl_easy_setopt(ftp->curl, CURLOPT_SEEKDATA, &stream);
		curl_easy_setopt(ftp->curl, CURLOPT_WRITEDATA, NULL);
		curl_easy_setopt(ftp->curl, CURLOPT_INFILESIZE_LARGE,
				 (curl_off_t)io_u->xfer_buflen);

		res = curl_easy_perform(ftp->curl);
		curl_easy_getinfo(ftp->curl, CURLINFO_RESPONSE_CODE, &resp);
		if (res == CURLE_OK)
			return FIO_Q_COMPLETED;
		log_err("fio: FTP STOR failed (curl=%d, resp=%ld)\n", res, resp);
	} else if (io_u->ddir == DDIR_READ) {
		curl_easy_setopt(ftp->curl, CURLOPT_UPLOAD, 0L);
		curl_easy_setopt(ftp->curl, CURLOPT_WRITEDATA, &stream);
		curl_easy_setopt(ftp->curl, CURLOPT_READDATA, NULL);

		res = curl_easy_perform(ftp->curl);
		curl_easy_getinfo(ftp->curl, CURLINFO_RESPONSE_CODE, &resp);
		if (res == CURLE_OK) {
			if (stream.pos < stream.max)
				memset(&stream.buf[stream.pos], 0,
				       stream.max - stream.pos);
			return FIO_Q_COMPLETED;
		}
		if (res == CURLE_REMOTE_FILE_NOT_FOUND) {
			/* object doesn't exist; pretend we read zeroes */
			memset(io_u->xfer_buf, 0, io_u->xfer_buflen);
			return FIO_Q_COMPLETED;
		}
		log_err("fio: FTP RETR failed (curl=%d, resp=%ld)\n", res, resp);
	} else {
		log_err("fio: FTP engine only supports READ/WRITE/TRIM\n");
	}

	io_u->error = EIO;
	td_verror(td, io_u->error, "transfer");
	return FIO_Q_COMPLETED;
}

static struct io_u *fio_ftp_event(struct thread_data *td, int event)
{
	return NULL;
}

static int fio_ftp_getevents(struct thread_data *td, unsigned int min,
			     unsigned int max, const struct timespec *t)
{
	return 0;
}

static void fio_ftp_cleanup(struct thread_data *td)
{
	struct ftp_data *ftp = td->io_ops_data;

	if (ftp) {
		if (ftp->curl)
			curl_easy_cleanup(ftp->curl);
		free(ftp);
		td->io_ops_data = NULL;
	}
}

static int fio_ftp_setup(struct thread_data *td)
{
	struct ftp_data *ftp;
	struct ftp_options *o = td->eo;

	ftp = calloc(1, sizeof(*ftp));
	if (!ftp) {
		log_err("fio: calloc failed in ftp engine\n");
		return 1;
	}

	ftp->curl = curl_easy_init();
	if (!ftp->curl) {
		log_err("fio: curl_easy_init failed\n");
		free(ftp);
		return 1;
	}

	if (o->verbose)
		curl_easy_setopt(ftp->curl, CURLOPT_VERBOSE, 1L);
	curl_easy_setopt(ftp->curl, CURLOPT_NOPROGRESS, 1L);
	curl_easy_setopt(ftp->curl, CURLOPT_FOLLOWLOCATION, 0L);

#if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0 */
	curl_easy_setopt(ftp->curl, CURLOPT_PROTOCOLS_STR, "ftp,ftps");
#else
	curl_easy_setopt(ftp->curl, CURLOPT_PROTOCOLS,
			 (long)(CURLPROTO_FTP | CURLPROTO_FTPS));
#endif

	/* passive data connections only (libcurl default, set explicitly) */
	curl_easy_setopt(ftp->curl, CURLOPT_FTPPORT, NULL);
	curl_easy_setopt(ftp->curl, CURLOPT_FTP_USE_EPSV, 1L);

	curl_easy_setopt(ftp->curl, CURLOPT_READFUNCTION, _ftp_read);
	curl_easy_setopt(ftp->curl, CURLOPT_WRITEFUNCTION, _ftp_write);
	curl_easy_setopt(ftp->curl, CURLOPT_SEEKFUNCTION, _ftp_seek);

	switch (o->tls) {
	case FIO_FTP_TLS_OFF:
		curl_easy_setopt(ftp->curl, CURLOPT_USE_SSL, (long)CURLUSESSL_NONE);
		break;
	case FIO_FTP_TLS_EXPLICIT:
		curl_easy_setopt(ftp->curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
		curl_easy_setopt(ftp->curl, CURLOPT_FTPSSLAUTH, (long)CURLFTPAUTH_DEFAULT);
		break;
	case FIO_FTP_TLS_IMPLICIT:
		curl_easy_setopt(ftp->curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
		break;
	case FIO_FTP_TLS_INSECURE:
		curl_easy_setopt(ftp->curl, CURLOPT_USE_SSL, (long)CURLUSESSL_ALL);
		curl_easy_setopt(ftp->curl, CURLOPT_FTPSSLAUTH, (long)CURLFTPAUTH_DEFAULT);
		curl_easy_setopt(ftp->curl, CURLOPT_SSL_VERIFYPEER, 0L);
		curl_easy_setopt(ftp->curl, CURLOPT_SSL_VERIFYHOST, 0L);
		break;
	}

	if (o->user)
		curl_easy_setopt(ftp->curl, CURLOPT_USERNAME, o->user);
	if (o->pass)
		curl_easy_setopt(ftp->curl, CURLOPT_PASSWORD, o->pass);

	td->io_ops_data = ftp;

	/* Force single-process mode: curl easy handles aren't fork-safe. */
	td->o.use_thread = 1;

	return 0;
}

static int fio_ftp_open(struct thread_data *td, struct fio_file *f)
{
	return 0;
}

static int fio_ftp_invalidate(struct thread_data *td, struct fio_file *f)
{
	return 0;
}

FIO_STATIC struct ioengine_ops ioengine = {
	.name			= "ftp",
	.version		= FIO_IOOPS_VERSION,
	.flags			= FIO_DISKLESSIO | FIO_SYNCIO,
	.setup			= fio_ftp_setup,
	.queue			= fio_ftp_queue,
	.getevents		= fio_ftp_getevents,
	.event			= fio_ftp_event,
	.cleanup		= fio_ftp_cleanup,
	.open_file		= fio_ftp_open,
	.invalidate		= fio_ftp_invalidate,
	.options		= options,
	.option_struct_size	= sizeof(struct ftp_options),
};

static void fio_init fio_ftp_register(void)
{
	register_ioengine(&ioengine);
}

static void fio_exit fio_ftp_unregister(void)
{
	unregister_ioengine(&ioengine);
}
