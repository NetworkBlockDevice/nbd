#include "string_replace.h"
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

/**
 *  Calculate the output length after replacing "%s" and "%%" sequences.
 *
 *  @param input the string to scan
 *  @param replacement_text the text inserted for each "%s"
 *  @return the output length, or -1 if no replaceable sequence is present or
 *          the output length is too large
 */
static
int string_replace_scan(const char* input, const char* replacement_text) {
	const size_t replacement_length = strlen(replacement_text);
	size_t required_length = 0;
	bool has_replaceable_sequence = false;

	while(*input){
		if(*input == '%') {
			if(input[1] == '%' || input[1] == 's') {
				has_replaceable_sequence = true;
				if(input[1] == 's') {
					if(replacement_length > (size_t)INT_MAX - 1 - required_length)
						return -1;
					required_length += replacement_length;
				} else {
					if(required_length >= (size_t)INT_MAX - 1)
						return -1;
					++required_length;
				}
				input += 2;
				continue;
			}
		}
		if(required_length >= (size_t)INT_MAX - 1)
			return -1;
		++required_length;
		++input;
	}

	return has_replaceable_sequence ? (int)required_length : -1;
}


/**
 *  Replace each "%s" in input with replacement_text and each "%%" with "%".
 *  Other percent sequences are copied unchanged.
 *
 *  @param input the string to process
 *  @param replacement_text the text inserted for each "%s"
 *  @return a newly allocated, NUL-terminated string if a replacement is made;
 *          NULL if no replacement is needed, the output is too large, or
 *          allocation fails. The caller must free the returned string.
 */
char* string_replace(const char* input, const char* replacement_text) {
	const int output_length = string_replace_scan(input, replacement_text);
	if(output_length == -1)
		return NULL;

	char* result = malloc((size_t)output_length + 1);
	if(result == NULL)
		return NULL;

	char* output_cursor = result;
	const size_t replacement_length = strlen(replacement_text);
	while(*input) {
		if(*input == '%' && input[1] == '%') {
			*output_cursor++ = '%';
			input += 2;
		} else if(*input == '%' && input[1] == 's') {
			memcpy(output_cursor, replacement_text, replacement_length);
			output_cursor += replacement_length;
			input += 2;
		} else {
			*output_cursor++ = *input++;
		}
	}
	*output_cursor = '\0';

	return result;
}
