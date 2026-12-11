#include "digisign.h"

#include <netinet/in.h>
#include <limits.h>
#include <openssl/ssl.h>
#include <sys/types.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <unistd.h>

typedef struct {
	struct in6_addr host;
	in_port_t port;
	task_t task;
	unsigned char file[PATH_MAX];
} args_t;
typedef enum {
	undefined_arg_e,
	host_e,
	port_e,
	task_e,
	file_e,
} arg_t;

static void process_args(int argc, char *argv[], args_t *args);
static void socket_connect(args_t *args);
static void process_arg_name(unsigned char *arg_name, arg_t *arg, unsigned int *invalid_command_line_parameter);
static void process_arg_value(unsigned char *arg_value, arg_t arg, unsigned int *invalid_command_line_parameter, args_t *args);
static SSL *mtls_connect(int fd);
static void socket_transfer_data(SSL *ssl, args_t *args);

int main(int argc, char *argv[], char *envp[])
{

	args_t args = {0};

	process_args(argc, argv, &args);
	socket_connect(&args);

	return 0;

}

static void process_args(int argc, char *argv[], args_t *args)
{

	int invalid_command_line_parameter = 0;
	arg_t arg = undefined_arg_e;
	struct in6_addr sin6_addr = {0};
	int cnt = 0;

	memset(args, 0, sizeof(args_t));
	for (cnt = 1; cnt < argc; cnt++) {
		if (invalid_command_line_parameter == 1)
			break;
		if (arg == undefined_arg_e) {
			process_arg_name(argv[cnt], &arg, &invalid_command_line_parameter);
		} else {
			process_arg_value(argv[cnt], arg, &invalid_command_line_parameter, args);
			arg = undefined_arg_e;
		}
	}
	if (arg != undefined_arg_e) {
		invalid_command_line_parameter = 1;
	}
	if (invalid_command_line_parameter != 1) {
		memset(&sin6_addr, 0, sizeof(struct in6_addr));
		if (memcmp(&args->host, &sin6_addr, sizeof(struct in6_addr)) == 0) {
			invalid_command_line_parameter = 1;
		} else if (args->port == 0) {
			invalid_command_line_parameter = 1;
		} else if (args->task == undefined_task_e) {
			invalid_command_line_parameter = 1;
		} else if (strlen(args->file) == 0 && (args->task == sign_e || args->task == verify_e || args->task == getpubkey_e)) {
			invalid_command_line_parameter = 1;
		}
	}
	if (invalid_command_line_parameter == 1) {
		printf("Usage: client [OPTION]...\n");
		printf("OPTIONS\n");
		printf("    -h HOST\n");
		printf("        IPv6 address of HSM applience\n");
		printf("    -p PORT\n");
		printf("        TCP/IP port number of HSM applience\n");
		printf("    -t TASK\n");
		printf("        task to be performed (genkeys, sign, verify or getpubkey)\n");
		printf("    -f FILE\n");
		printf("        pathname of document file or pubkey file\n");
		printf("EXAMPLE\n");
		printf("    The following example will sign /resume.pdf\n");
		printf("        client -h fe80::5d6c:415d:f000:e238 -p 8080 -t sign -f /resume.pdf\n");
		exit(0);
	}

	return;

}

static void socket_connect(args_t *args)
{

	struct ifaddrs *ifaddr = NULL;
	struct ifaddrs *ifa = NULL;
	struct sockaddr_in6 addr = {0};
	unsigned char buf[0x100] = {0};
	int sockfd = 0;
	int opt_reuseaddr = 0;
	int opt_sndbuff = 0;
	socklen_t addrlen = 0;
	SSL *ssl = NULL;

	if (getifaddrs(&ifaddr) == -1)
		goto lerror;
	for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET6)
			continue;
		addr = *((struct sockaddr_in6 *)(ifa->ifa_addr));
		if (inet_ntop(addr.sin6_family, &addr.sin6_addr, buf, sizeof(buf)) == NULL)
			continue;
		if (strlen(buf) < 6 || memcmp(buf, "fe80::", 6) != 0)
			continue;
		if ((sockfd = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)) == -1)
			continue;
		opt_reuseaddr = 1;
		if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt_reuseaddr, sizeof(opt_reuseaddr)) == -1)
			continue;
		opt_sndbuff = SNDBUFF_MAX;
		if (setsockopt(sockfd, SOL_SOCKET, SO_SNDBUFFORCE, &opt_sndbuff, sizeof(opt_sndbuff)) == -1)
			continue;
		addr.sin6_port = htons(0);
		addrlen = sizeof(struct sockaddr_in6);
		if (bind(sockfd, (struct sockaddr *)&addr, addrlen) == -1)
			continue;
		if (getsockname(sockfd, (struct sockaddr *)&addr, &addrlen) == -1)
			continue;
		printf("bind tcp/ip addr: [%s]:%d\n", buf, ntohs(addr.sin6_port));
		addr.sin6_addr = args->host;
		addr.sin6_port = args->port;
		if (connect(sockfd, (const struct sockaddr *)&addr, sizeof(struct sockaddr_in6)) != -1) {
			ssl = mtls_connect(sockfd);
			socket_transfer_data(ssl, args);
		}
		shutdown(sockfd, SHUT_RDWR);
		close(sockfd);
		break;
	}

lerror:

	return;

}

static void process_arg_name(unsigned char *arg_name, arg_t *arg, unsigned int *invalid_command_line_parameter)
{

	if (strcmp(arg_name, "-h") == 0) {
		*arg = host_e;
	} else if (strcmp(arg_name, "-p") == 0) {
		*arg = port_e;
	} else if (strcmp(arg_name, "-t") == 0) {
		*arg = task_e;
	} else if (strcmp(arg_name, "-f") == 0) {
		*arg = file_e;
	} else {
		*invalid_command_line_parameter = 1;
	}

	return;

}

static void process_arg_value(unsigned char *arg_value, arg_t arg, unsigned int *invalid_command_line_parameter, args_t *args)
{

	switch (arg) {
		case host_e:
			if (inet_pton(AF_INET6, arg_value, &args->host) != 1) {
				memset(&args->host, 0, sizeof(struct in6_addr));
			}
			break;
		case port_e:
			args->port = htons(atoi(arg_value));
			break;
		case task_e:
			if (strcmp(arg_value, "genkeys") == 0) {
				args->task = genkeys_e;
			} else if (strcmp(arg_value, "sign") == 0) {
				args->task = sign_e;
			} else if (strcmp(arg_value, "verify") == 0) {
				args->task = verify_e;
			} else if (strcmp(arg_value, "getpubkey") == 0) {
				args->task = getpubkey_e;
			} else {
				*invalid_command_line_parameter = 1;
			}
			break;
		case file_e:
			strcpy(args->file, arg_value);
			break;
		default:
			*invalid_command_line_parameter = 1;
			break;
	}

	return;

}

static SSL *mtls_connect(int fd)
{

	const SSL_METHOD *method = NULL;
	SSL_CTX *ctx = NULL;
	SSL *ssl = NULL;
	int return_value = 0;

	SSL_load_error_strings();
	return_value = SSL_library_init();
	if (return_value != 1) {
		printf("SSL_library_init: %d\n", return_value);
		goto lerror;
	}
	method = TLS_client_method();
	if (method == NULL) {
		printf("TLS_client_method: %p\n", method);
		goto lerror;
	}
	ctx = SSL_CTX_new(method);
	if (ctx == NULL) {
		printf("SSL_CTX_new: %p\n", ctx);
		goto lerror;
	}
	return_value = SSL_CTX_load_verify_locations(ctx, PATHNAME_MTLS_CA, NULL);
	if (return_value != 1) {
		printf("SSL_CTX_load_verify_locations: %d\n", return_value);
		goto lerror;
	}
	return_value = SSL_CTX_use_certificate_file(ctx, PATHNAME_MTLS_CLIENT_CERTIFICATE, SSL_FILETYPE_PEM);
	if (return_value != 1) {
		printf("SSL_CTX_use_certificate_file: %d\n", return_value);
		goto lerror;
	}
	return_value = SSL_CTX_use_PrivateKey_file(ctx, PATHNAME_MTLS_CLIENT_KEY, SSL_FILETYPE_PEM);
	if (return_value != 1) {
		printf("SSL_CTX_use_PrivateKey_file: %d\n", return_value);
		goto lerror;
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	ssl = SSL_new(ctx);
	if (ssl == NULL) {
		printf("SSL_new: %p\n", ssl);
		goto lerror;
	}
	return_value = SSL_set_fd(ssl, fd);
	if (return_value != 1) {
		printf("SSL_set_fd: %d\n", return_value);
		goto lerror;
	}
	return_value = SSL_connect(ssl);
	if (return_value != 1) {
		printf("SSL_accept: %d\n", return_value);
		goto lerror;
	}
	goto lreturn;

lerror:
	exit(0);
lreturn:

	return ssl;

}

static void socket_transfer_data(SSL *ssl, args_t *args)
{

	request_t request = {0};
	unsigned char pathname[PATH_MAX] = {0};
	unsigned char *payload_document = NULL;
	unsigned char *payload_signature = NULL;
	unsigned int sndbuff_max = 0;
	unsigned int sndbuff_max_count = 0;
	unsigned int len = 0;
	response_t response = {0};
	unsigned char *payload_response = NULL;
	unsigned int cnt = 0;

	memset(&request, 0, sizeof(request_t));
	request.task = args->task;
	if (args->task == sign_e || args->task == verify_e) {
		sprintf(pathname, "%s", args->file);
		load_from_file(pathname, &payload_document, &request.payload_document_len);
	}
	if (args->task == verify_e) {
		sprintf(pathname, "%s.signature", args->file);
		load_from_file(pathname, &payload_signature, &request.payload_signature_len);
	}
	SSL_write(ssl, &request, sizeof(request_t));
	if (request.payload_document_len > 0) {
		sndbuff_max = SNDBUFF_MAX >> 1;
		sndbuff_max_count = request.payload_document_len / sndbuff_max;
		for (cnt = 0; cnt < sndbuff_max_count + 1; cnt++) {
			len = cnt == sndbuff_max_count ? request.payload_document_len % sndbuff_max : sndbuff_max;
			if (len > 0) {
				SSL_write(ssl, &payload_document[cnt * sndbuff_max], len);
			}
		}
		free(payload_document);
	}
	if (request.payload_signature_len > 0) {
		sndbuff_max = SNDBUFF_MAX >> 1;
		sndbuff_max_count = request.payload_signature_len / sndbuff_max;
		for (cnt = 0; cnt < sndbuff_max_count + 1; cnt++) {
			len = cnt == sndbuff_max_count ? request.payload_signature_len % sndbuff_max : sndbuff_max;
			if (len > 0) {
				SSL_write(ssl, &payload_signature[cnt * sndbuff_max], len);
			}
		}
		free(payload_signature);
	}
	SSL_read(ssl, &response, sizeof(response_t));
	printf("payload_len: %d\n", response.payload_len);
	if (response.payload_len > 0) {
		payload_response = malloc(response.payload_len);
		SSL_read(ssl, payload_response, response.payload_len);
		switch (args->task) {
			case sign_e:
				sprintf(pathname, "%s.signature", args->file);
				break;
			case verify_e:
				printf("verification result: %.*s", response.payload_len, payload_response);
				sprintf(pathname, "%s.verification.result", args->file);
				break;
			case getpubkey_e:
				sprintf(pathname, "%s", args->file);
				break;
			default:
				exit(0);
				break;
		}
		save_to_file(pathname, payload_response, response.payload_len);
		free(payload_response);
	}

	return;

}
