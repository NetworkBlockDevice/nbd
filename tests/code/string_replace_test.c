#include "string_replace.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
	char *result = string_replace("prerun %s; echo %% %s", "'/tmp/export'");
	assert(result != NULL);
	assert(strcmp(result, "prerun '/tmp/export'; echo % '/tmp/export'") == 0);
	free(result);

	result = string_replace("%s", "");
	assert(result != NULL);
	assert(strcmp(result, "") == 0);
	free(result);

	assert(string_replace("literal %x and trailing %", "file") == NULL);
	return 0;
}
