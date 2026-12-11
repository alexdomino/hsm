#ifndef __HSM_H__
#define __HSM_H__

#include <stddef.h>

#define FALCON_LOGN 9 // set to 9 for falcon-512, set to 10 for falcon-1024
#define FALCON_PRIV_LEN FALCON_PRIVKEY_SIZE(FALCON_LOGN)
#define FALCON_PUB_LEN FALCON_PUBKEY_SIZE(FALCON_LOGN)
#define FALCON_SIG_TYPE FALCON_SIG_PADDED
#define FALCON_SIG_LEN FALCON_SIG_PADDED_SIZE(FALCON_LOGN)

#define PATHNAME_KEY_PRIVATE "/opt/hsm/key.private"
#define PATHNAME_KEY_PUBLIC "/opt/hsm/key.public"
#define PATHNAME_VERIFICATION_RESULT "/opt/hsm/verification.result"
#define SNDBUFF_MAX 0x00100000
#define PATHNAME_MTLS_CA "/opt/hsm/ca.crt"
#define PATHNAME_MTLS_SERVER_CERTIFICATE "/opt/hsm/server.crt"
#define PATHNAME_MTLS_SERVER_KEY "/opt/hsm/server.key"
#define PATHNAME_DOCUMENT "/opt/hsm/document"
#define PATHNAME_SIGNATURE "/opt/hsm/signature"
#define PATHNAME_DIGISIGN_EXECUTABLE "/opt/hsm/digisign"
#define PATHNAME_MTLS_CLIENT_CERTIFICATE "/opt/hsm/client.crt"
#define PATHNAME_MTLS_CLIENT_KEY "/opt/hsm/client.key"

typedef enum {
	undefined_task_e,
	genkeys_e,
	sign_e,
	verify_e,
	getpubkey_e,
} task_t;
typedef struct {
	task_t task;
	unsigned int payload_document_len;
	unsigned int payload_signature_len;
} request_t;
typedef struct {
	unsigned int payload_len;
} response_t;

void save_to_file(unsigned char *pathname, void *buf, size_t count);
void load_from_file(unsigned char *pathname, unsigned char **buf, unsigned int *count);

#endif
