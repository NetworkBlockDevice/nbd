#ifndef NBD_STRING_REPLACE_H
#define NBD_STRING_REPLACE_H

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
char* string_replace(const char* input, const char* replacement_text);


#endif //  NBD_STRING_REPLACE_H
