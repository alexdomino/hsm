#define _GNU_SOURCE

#include "digisign.h"

#include <openssl/ssl.h>
#include <netinet/in.h>
#include <unistd.h>
#include <sys/types.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <sys/wait.h>

static void socket_listen(void);
static void socket_accept(int listenfd);
static SSL_CTX *mtls_init(void);
static SSL *mtls_accept(SSL_CTX *ctx, int fd);
static void socket_transfer_data(SSL *ssl);
static void digisign(task_t task);

int main(int argc, char *argv[], char *envp[])
{

	socket_listen();

	return 0;

}

static void socket_listen(void)
{

	int sockfd = 0;
	struct ifaddrs *ifaddr = NULL;
	struct ifaddrs *ifa = NULL;
	struct sockaddr_in6 addr = {0};
	unsigned char buf[0x100] = {0};
	int opt_reuseaddr = 0;
	socklen_t addrlen = 0;

	while (1) {
		if (sockfd > 0) {
			shutdown(sockfd, SHUT_RDWR);
			close(sockfd);
			sockfd = 0;
		}
		if (getifaddrs(&ifaddr) != -1) {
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
				addr.sin6_port = htons(8080);
				addrlen = sizeof(struct sockaddr_in6);
				if (bind(sockfd, (struct sockaddr *)&addr, addrlen) == -1)
					continue;
				if (listen(sockfd, SOMAXCONN) == -1)
					continue;
				if (getsockname(sockfd, (struct sockaddr *)&addr, &addrlen) == -1)
					continue;
				printf("listen tcp/ip addr: [%s]:%d\n", buf, ntohs(addr.sin6_port));
				socket_accept(sockfd);
				exit(0);
			}
			freeifaddrs(ifaddr);
			exit(0);
		}
		sleep(1);
	}

	return;

}

static void socket_accept(int listenfd)
{

	SSL_CTX * ctx = NULL;
	fd_set readfds = {0};
	int nfds = 0;
	int number_of_file_descriptors = 0;
	int sockfd = 0;
	int opt_sndbuff = 0;
	socklen_t addrlen = 0;
	struct sockaddr_in6 addr = {0};
	unsigned char buf[0x100] = {0};
	SSL *ssl = NULL;

	ctx = mtls_init();
	while (1) {
		FD_ZERO(&readfds);
		FD_SET(listenfd, &readfds);
		nfds = listenfd+ 1;
		number_of_file_descriptors = select(nfds, &readfds, NULL, NULL, NULL);
		if (number_of_file_descriptors != 1)
			continue;
		if (!FD_ISSET(listenfd, &readfds))
			continue;
		if ((sockfd = accept(listenfd, NULL, NULL)) == -1)
			continue;
		opt_sndbuff = SNDBUFF_MAX;
		if (setsockopt(sockfd, SOL_SOCKET, SO_SNDBUFFORCE, &opt_sndbuff, sizeof(opt_sndbuff)) == -1)
			continue;
		addrlen = sizeof(struct sockaddr_in6);
		if (getsockname(sockfd, (struct sockaddr *)&addr, &addrlen) == -1)
			continue;
		if (inet_ntop(addr.sin6_family, &addr.sin6_addr, buf, sizeof(buf)) == NULL)
			continue;
		printf("accept tcp/ip addr: [%s]:%d\n", buf, ntohs(addr.sin6_port));
		addrlen = sizeof(struct sockaddr_in6);
		if (getpeername(sockfd, (struct sockaddr *)&addr, &addrlen) == -1)
			continue;
		if (inet_ntop(addr.sin6_family, &addr.sin6_addr, buf, sizeof(buf)) == NULL)
			continue;
		printf("peer tcp/ip addr: [%s]:%d\n", buf, ntohs(addr.sin6_port));
		ssl = mtls_accept(ctx, sockfd);
		if (ssl != NULL) {
			socket_transfer_data(ssl);
		}
	}

	return;

}

static SSL_CTX *mtls_init(void)
{

	const SSL_METHOD *method = NULL;
	SSL_CTX *ctx = NULL;
	int return_value = 0;

	SSL_load_error_strings();
	return_value = SSL_library_init();
	if (return_value != 1) {
		printf("SSL_library_init: %d\n", return_value);
		goto lerror;
	}
	method = TLS_server_method();
	if (method == NULL) {
		printf("TLS_server_method: %p\n", method);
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
	return_value = SSL_CTX_use_certificate_file(ctx, PATHNAME_MTLS_SERVER_CERTIFICATE, SSL_FILETYPE_PEM);
	if (return_value != 1) {
		printf("SSL_CTX_use_certificate_file: %d\n", return_value);
		goto lerror;
	}
	return_value = SSL_CTX_use_PrivateKey_file(ctx, PATHNAME_MTLS_SERVER_KEY, SSL_FILETYPE_PEM);
	if (return_value != 1) {
		printf("SSL_CTX_use_PrivateKey_file: %d\n", return_value);
		goto lerror;
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	goto lreturn;

lerror:
	exit(0);
lreturn:

	return ctx;

}

static SSL *mtls_accept(SSL_CTX *ctx, int fd)
{

	SSL *ssl = NULL;
	int return_value = 0;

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
	return_value = SSL_accept(ssl);
	if (return_value != 1) {
		printf("SSL_accept: %d\n", return_value);
		goto lerror;
	}
	goto lreturn;

lerror:
	ssl = NULL;
lreturn:

	return ssl;

}

static void socket_transfer_data(SSL *ssl)
{

	request_t request = {0};
	unsigned char *payload = NULL;
	unsigned char *pathname = NULL;
	response_t response = {0};

	if (SSL_read(ssl, &request, sizeof(request_t)) != sizeof(request_t))
		goto lerror;
	remove(PATHNAME_DOCUMENT);
	remove(PATHNAME_SIGNATURE);
	remove(PATHNAME_VERIFICATION_RESULT);
	printf("task: %d, payload_document_len: %d\n", request.task, request.payload_document_len);
	if (request.payload_document_len > 0) {
		payload = malloc(request.payload_document_len);
		SSL_read(ssl, payload, request.payload_document_len);
		save_to_file(PATHNAME_DOCUMENT, payload, request.payload_document_len);
		free(payload);
		printf("task: %d, payload_signature_len: %d\n", request.task, request.payload_signature_len);
		if (request.payload_signature_len > 0) {
			payload = malloc(request.payload_signature_len);
			SSL_read(ssl, payload, request.payload_signature_len);
			save_to_file(PATHNAME_SIGNATURE, payload, request.payload_signature_len);
			free(payload);
		}
	}
	if (request.task != getpubkey_e) {
		digisign(request.task);
	}
	switch (request.task) {
		case sign_e:
			pathname = PATHNAME_SIGNATURE;
			break;
		case verify_e:
			pathname = PATHNAME_VERIFICATION_RESULT;
			break;
		case getpubkey_e:
			pathname = PATHNAME_KEY_PUBLIC;
			break;
	}
	memset(&response, 0, sizeof(response_t));
	if (pathname != NULL) {
		load_from_file(pathname, &payload, &response.payload_len);
	}
	SSL_write(ssl, &response, sizeof(response_t));
	if (response.payload_len > 0) {
		SSL_write(ssl, payload, response.payload_len);
		free(payload);
	}

lerror:

	return;

}

static void digisign(task_t task)
{

	pid_t pid = 0;
	char **argv = NULL;
	char *argv_genkeys[] = {PATHNAME_DIGISIGN_EXECUTABLE, "-t", "genkeys", 0};
	char *argv_sign[] = {PATHNAME_DIGISIGN_EXECUTABLE, "-t", "sign", "-f", PATHNAME_DOCUMENT, "-s", PATHNAME_SIGNATURE, 0};
	char *argv_verify[] = {PATHNAME_DIGISIGN_EXECUTABLE, "-t", "verify", "-f", PATHNAME_DOCUMENT, "-s", PATHNAME_SIGNATURE, 0};
	char *envp[] = {0};

	pid = fork();
	switch (pid) {
		case -1:
			break;
		case 0:
			close_range(3, ~0U, 0);
			switch (task) {
				case genkeys_e:
					argv = argv_genkeys;
					break;
				case sign_e:
					argv = argv_sign;
					break;
				case verify_e:
					argv = argv_verify;
					break;
			}
			execve(PATHNAME_DIGISIGN_EXECUTABLE, argv, envp);
			break;
		default:
			waitpid(pid, NULL, 0);
			break;
	}

	return;

}
