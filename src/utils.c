#include "digisign.h"

#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

void save_to_file(unsigned char *pathname, void *buf, size_t count)
{

	int fd = 0;

	fd = open(pathname, O_CREAT | O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR);
	write(fd, buf, count);
	close(fd);

	return;

}

void load_from_file(unsigned char *pathname, unsigned char **buf, unsigned int *count)
{

	int fd = 0;
	int len = 0;

	fd = open(pathname, O_RDONLY);
	if (fd == -1) {
		printf("%s file is missing.\n", pathname);
		exit(0);
	}
	len = lseek(fd, 0, SEEK_END);
	if (len < 1) {
		printf("%s file size (%d) is invalid.\n", pathname, len);
		exit(0);
	}
	lseek(fd, 0, SEEK_SET);
	*buf = malloc(len);
	read(fd, *buf, len);
	close(fd);
	if (count != NULL) {
		*count = len;
	}

	return;

}
