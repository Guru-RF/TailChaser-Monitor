// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

void client_message(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define log_error client_message
#define log_warn client_message
#define log_info(...) ((void)0)
