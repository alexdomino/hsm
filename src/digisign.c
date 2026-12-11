#include "digisign.h"
#include "falcon.h"

#include <limits.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
	task_t task;
	unsigned char file_document[PATH_MAX];
	unsigned char file_signature[PATH_MAX];
} args_t;
typedef enum {
	undefined_arg_e,
	task_e,
	file_document_e,
	file_signature_e,
} arg_t;

static void process_args(int argc, char *argv[], args_t *args);
static void task_genkeys(void);
static void task_sign(unsigned char *pathname_document, unsigned char *pathname_signature);
static void task_verify(unsigned char *pathname_document, unsigned char *pathname_signature);
static void process_arg_name(unsigned char *arg_name, arg_t *arg, unsigned int *invalid_command_line_parameter);
static void process_arg_value(unsigned char *arg_value, arg_t arg, unsigned int *invalid_command_line_parameter, args_t *args);
static void digisign_genkeys(unsigned char *key_private, unsigned char *key_public);
static void digisign_sign(unsigned char *key_private, unsigned char *payload, unsigned int payload_len, unsigned char *signature);
static int digisign_verify(unsigned char *signature, unsigned char *key_public, unsigned char *payload, unsigned int payload_len);

int main(int argc, char *argv[], char *envp[])
{

	args_t args = {0};

	process_args(argc, argv, &args);
	switch (args.task) {
		case genkeys_e:
			task_genkeys();
			break;
		case sign_e:
			task_sign(args.file_document, args.file_signature);
			break;
		case verify_e:
			task_verify(args.file_document, args.file_signature);
			break;
	}

	return 0;

}

static void process_args(int argc, char *argv[], args_t *args)
{

	unsigned int invalid_command_line_parameter = 0;
	arg_t arg = undefined_arg_e;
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
		if (args->task == undefined_task_e) {
			invalid_command_line_parameter = 1;
		} else if ((strlen(args->file_document) == 0 || strlen(args->file_signature) == 0) && (args->task == sign_e || args->task == verify_e)) {
			invalid_command_line_parameter = 1;
		}
	}
	if (invalid_command_line_parameter == 1) {
		printf("Usage: digisign [OPTION]...\n");
		printf("OPTIONS\n");
		printf("    -t TASK\n");
		printf("        task to be performed (genkeys, sign or verify)\n");
		printf("    -f FILE\n");
		printf("        pathname of document\n");
		printf("    -s FILE\n");
		printf("        pathname of signature\n");
		printf("EXAMPLE\n");
		printf("    The following example will sign /resume.pdf\n");
		printf("        digisign -t sign -f /resume.pdf\n");
		exit(0);
	}

	return;

}

static void task_genkeys(void)
{

	unsigned char *key_private = NULL;
	unsigned char *key_public = NULL;

	key_private = malloc(FALCON_PRIV_LEN);
	key_public = malloc(FALCON_PUB_LEN);
	digisign_genkeys(key_private, key_public);
	save_to_file(PATHNAME_KEY_PRIVATE, key_private, FALCON_PRIV_LEN);
	save_to_file(PATHNAME_KEY_PUBLIC, key_public, FALCON_PUB_LEN);
	free(key_private);
	free(key_public);

	return;

}

static void task_sign(unsigned char *pathname_document, unsigned char *pathname_signature)
{

	unsigned char *key_private = NULL;
	unsigned char *payload = NULL;
	unsigned int payload_len = 0;
	unsigned char *signature = NULL;

	load_from_file(PATHNAME_KEY_PRIVATE, &key_private, NULL);
	load_from_file(pathname_document, &payload, &payload_len);
	signature = malloc(FALCON_SIG_LEN);
	digisign_sign(key_private, payload, payload_len, signature);
	save_to_file(pathname_signature, signature, FALCON_SIG_LEN);
	free(key_private);
	free(payload);
	free(signature);

	return;

}

static void task_verify(unsigned char *pathname_document, unsigned char *pathname_signature)
{

	unsigned char *signature = NULL;
	unsigned char *key_public = NULL;
	unsigned char *payload = NULL;
	unsigned int payload_len = 0;
	unsigned char *buf = NULL;
	int return_value = 0;

	load_from_file(pathname_signature, &signature, NULL);
	load_from_file(PATHNAME_KEY_PUBLIC, &key_public, NULL);
	load_from_file(pathname_document, &payload, &payload_len);
	return_value = digisign_verify(signature, key_public, payload, payload_len);
	buf = malloc(0x100);
	sprintf(buf, "%d\n", return_value);
	save_to_file(PATHNAME_VERIFICATION_RESULT, buf, strlen(buf));
	free(buf);
	free(signature);
	free(key_public);
	free(payload);

	return;

}

static void process_arg_name(unsigned char *arg_name, arg_t *arg, unsigned int *invalid_command_line_parameter)
{

	if (strcmp(arg_name, "-t") == 0) {
		*arg = task_e;
	} else if (strcmp(arg_name, "-f") == 0) {
		*arg = file_document_e;
	} else if (strcmp(arg_name, "-s") == 0) {
		*arg = file_signature_e;
	} else {
		*invalid_command_line_parameter = 1;
	}

	return;

}

static void process_arg_value(unsigned char *arg_value, arg_t arg, unsigned int *invalid_command_line_parameter, args_t *args)
{

	switch (arg) {
		case task_e:
			if (strcmp(arg_value, "genkeys") == 0) {
				args->task = genkeys_e;
			} else if (strcmp(arg_value, "sign") == 0) {
				args->task = sign_e;
			} else if (strcmp(arg_value, "verify") == 0) {
				args->task = verify_e;
			} else {
				*invalid_command_line_parameter = 1;
			}
			break;
		case file_document_e:
			strcpy(args->file_document, arg_value);
			break;
		case file_signature_e:
			strcpy(args->file_signature, arg_value);
			break;
		default:
			*invalid_command_line_parameter = 1;
			break;
	}

	return;

}

static void digisign_genkeys(unsigned char *key_private, unsigned char *key_public)
{

	shake256_context rng = {0};
	unsigned char tmp[FALCON_TMPSIZE_KEYGEN(FALCON_LOGN)] = {0};
	int return_value = 0;

	memset(&rng, 0, sizeof(shake256_context));
	return_value = shake256_init_prng_from_system(&rng);
	printf("shake256_init_prng_from_system: %d\n", return_value);
	return_value = falcon_keygen_make(&rng, FALCON_LOGN, key_private, FALCON_PRIV_LEN, key_public, FALCON_PUB_LEN, tmp, sizeof(tmp));
	printf("falcon_keygen_make: %d\n", return_value);

	return;

}

static void digisign_sign(unsigned char *key_private, unsigned char *payload, unsigned int payload_len, unsigned char *signature)
{

	shake256_context rng = {0};
	size_t sig_len = 0;
	unsigned char tmp[FALCON_TMPSIZE_SIGNDYN(FALCON_LOGN)] = {0};
	int return_value = 0;

	memset(&rng, 0, sizeof(shake256_context));
	return_value = shake256_init_prng_from_system(&rng);
	printf("shake256_init_prng_from_system: %d\n", return_value);
	sig_len = FALCON_SIG_LEN;
	return_value = falcon_sign_dyn(&rng, signature, &sig_len, FALCON_SIG_TYPE, key_private, FALCON_PRIV_LEN, payload, payload_len, tmp, sizeof(tmp));
	printf("falcon_sign_dyn: %d\n", return_value);

	return;

}

static int digisign_verify(unsigned char *signature, unsigned char *key_public, unsigned char *payload, unsigned int payload_len)
{

	unsigned char tmp[FALCON_TMPSIZE_VERIFY(FALCON_LOGN)] = {0};
	int return_value = 0;

	return_value = falcon_verify(signature, FALCON_SIG_LEN, FALCON_SIG_TYPE, key_public, FALCON_PUB_LEN, payload, payload_len, tmp, sizeof(tmp));
	printf("falcon_verify: %d\n", return_value);

	return return_value;

}
