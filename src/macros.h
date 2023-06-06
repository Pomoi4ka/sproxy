#ifndef MACROS_H_
#define MACROS_H_

#define MAX(x, y) (x > y ? x : y)
#define MIN(x, y) (x < y ? x : y)
#define PARSE_PORT(arg, name, which) \
    do {                      \
        if (!arg) {       \
            fprintf(stderr, "%s: ERR: " which " was not provided\n", progname);   \
            return 1;    \
        }   \
\
        int port_result = parse_port(arg); \
        if (port_result < 0) { \
            fprintf(stderr, "%s: ERR: incorrect " which ": `%s`\n", progname, arg); \
            return 1; \
        } \
        name = port_result; \
    } while (0)


#endif // MACROS_H_
