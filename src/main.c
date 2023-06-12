#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <assert.h>
#include <inttypes.h>

#ifdef _WIN32
#   include <winsock2.h>
#else
#   include <sys/socket.h>
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <netinet/tcp.h>
#   include <sys/ioctl.h>
#   include <unistd.h>
#   include <errno.h>
#   include <poll.h>
#   include <signal.h>
#   include <fcntl.h>
#endif

#include "macros.h"
#include <stddef.h>

#define SPROXYDEF static inline

#define PASSWD_LEN 9
#define PACKET_REAEDER_BUFFER_SIZE (64<<10)
#define DEFAULT_CONNECTION_BUFFER_SIZE (2<<20) // 2 MiBs is enough for everyone
#define REMOTE_CONNECTION_BUFFER_THRESHOLD 4096

#ifdef _WIN32
#   define PACKED(x) __pragma(pack(push, 1)) x __pragma(pack(pop))
#else
#   define PACKED(x) x __attribute__((__packed__))
#endif

#define QUEUE_SIZE 10

#ifndef LOCALSERVERADDR
#define LOCALSERVERADDR \
    (1   << 8*3 | \
     0   << 8*2 | \
     0   << 8*1 | \
     127 << 8*0)
#endif //LOCALSERVERADDR

#ifndef _WIN32
#   define SPROXY_RECV(fd, buf, n) read(fd, buf, n)
#   define SPROXY_SEND(fd, buf, n) write(fd, buf, n)
#   define closesocket close
#else
#   define SPROXY_RECV(fd, buf, n) recv(fd, buf, n, 0)
#   define SPROXY_SEND(fd, buf, n) send(fd, buf, n, 0)
#   define sleep Sleep
#   define poll WSAPoll
typedef int socklen_t;
#endif

#ifndef _WIN32
typedef
#endif
enum {
    PACKET_LOGIN,
    PACKET_GREETING,
    PACKET_ESTABNEWC,
    PACKET_ASSOC,
    PACKET_CCLOSE,
    PACKET_CREAD,
    PACKET_CWRITE,
    PACKET_BYE
}

#ifdef _WIN32
;
typedef uint8_t
#endif

ProtoPID;

typedef PACKED(struct {
    ProtoPID pid;
    uint32_t remote_addr;
    uint16_t remote_port;
    char password[PASSWD_LEN];
}) ProtoLoginPacket;

typedef PACKED(struct {
    ProtoPID pid;
    uint32_t cid;
    uint32_t buffdata; // either delta or size
}) ProtoEstabNewCPacket, ProtoCReadPacket;

typedef PACKED(struct {
    ProtoPID pid;
    uint32_t cid; // ignored on serverside for estab packet
}) ProtoCClosePacket, ProtoAssocPacket;

typedef PACKED(struct {
    ProtoPID pid;
    uint32_t cid;
    uint16_t nb;
    char bytes[UINT16_MAX];
}) ProtoCWritePacket;

typedef union {
    ProtoPID id;
    ProtoLoginPacket     as_login;
    ProtoEstabNewCPacket as_estabnewc;
    ProtoCWritePacket    as_writep;
    ProtoCReadPacket     as_readp;
    ProtoCClosePacket    as_closep;
    ProtoAssocPacket     as_assocp;
    struct {ProtoPID pid;} as_bye, as_greeting;
} ProtoPacket;

SPROXYDEF size_t get_packet_size(ProtoPacket* packet)
{
    switch (packet->id) {
    case PACKET_LOGIN:
        return sizeof(packet->as_login);
    case PACKET_GREETING:
        return sizeof(packet->as_greeting);
    case PACKET_ESTABNEWC:
    case PACKET_CREAD:
        return sizeof(packet->as_readp);
    case PACKET_CCLOSE:
    case PACKET_ASSOC:
        return sizeof(packet->as_closep);
    case PACKET_CWRITE: {
        ProtoCWritePacket *pcwp = &packet->as_writep;

        if (pcwp->nb)
            return offsetof(ProtoCWritePacket, bytes) + pcwp->nb; // runtime size needed for packet_reader_read_packet implementaion
        else
            return sizeof(*pcwp);
    }
    case PACKET_BYE:
        return sizeof(packet->as_bye);
    }

    return INT64_MAX;
}

typedef struct {
    uint32_t off_write;
    uint32_t off_read;
    uint32_t avail;
    uint32_t size;
    char* buff;
} Buffer;

typedef struct {
    int fd;
    bool connecting;
    bool assoced; // ignored on proxyside
    bool closed;
    int rb_avail;
    Buffer lb;
} Connection;

typedef struct {
    Connection *cs;
    size_t count;
    size_t capacity;
    uint64_t *bitmap;
} ConnectionPool;

typedef struct {
    struct pollfd* pfds;
    size_t count;
    size_t capacity;
} PollPool;

SPROXYDEF struct pollfd* pollpool_append(PollPool* pp, int fd, int flags)
{
    if (pp->count >= pp->capacity) {
        pp->capacity += 128;
        pp->pfds = realloc(pp->pfds, pp->capacity*sizeof(*pp->pfds));
    }

    struct pollfd* result = &pp->pfds[pp->count++];
    *result = (struct pollfd) {
        .fd = fd,
        .events = flags,
    };

    return result;
}

#ifdef DEBUG
const char *__packet_to_str[] = {
    [PACKET_LOGIN] = "login packet",
    [PACKET_GREETING] = "greeting packet",
    [PACKET_ESTABNEWC] = "establish new connection packet",
    [PACKET_ASSOC] = "associate new id packet",
    [PACKET_CCLOSE] = "close packet",
    [PACKET_CREAD] = "read packet",
    [PACKET_CWRITE] = "write packet",
    [PACKET_BYE] = "bye packet",
};

SPROXYDEF const char* packet_to_str(int id)
{
    if (id > PACKET_BYE || id < PACKET_LOGIN)
        return "unknown packet";

    return __packet_to_str[id];
}
#endif

SPROXYDEF struct pollfd* pollpool_get_pfd_by_fd(PollPool* pp, int fd)
{
    for (size_t i = 0; i < pp->count; ++i) {
        if (pp->pfds[i].fd == fd)
            return &pp->pfds[i];
    }

    return NULL;
}

SPROXYDEF void pollpool_delete_fd(PollPool* pp, int fd)
{
    struct pollfd* src = &pp->pfds[--pp->count];
    for (size_t i = 0; i < pp->count; ++i) {
        if (pp->pfds[i].fd == fd) {
            struct pollfd* dst = &pp->pfds[i];
            memcpy(dst, src, sizeof(struct pollfd));
            return;
        }
    }
}

#ifdef DEBUG
SPROXYDEF void print_packet(const ProtoPacket* p)
{
    switch (p->id) {
        case PACKET_CWRITE:
            printf("    cid: %d\n", p->as_closep.cid);
            printf("    size: %d\n", p->as_writep.nb);
            printf("    bytes:\n");
            for (int j = 0; j < p->as_writep.nb / 32; ++j) {
                printf("      ");
                for (int i = 0; i < 32; ++i)
                    printf("%.2hhx ", p->as_writep.bytes[j*32 + i]);
                printf("\n");
            }
            break;
        case PACKET_ESTABNEWC:
            printf("    cid: %d\n", p->as_readp.cid);
            printf("    alloc: %d\n", p->as_readp.buffdata);
            break;
       case PACKET_CREAD:
            printf("    cid: %d\n", p->as_readp.cid);
            printf("    free: %d\n", p->as_readp.buffdata);
            break;
        case PACKET_CCLOSE:
        case PACKET_ASSOC:
            printf("    cid: %d\n", p->as_closep.cid);
        default: break;
    }

    printf("\n");
}
#endif

typedef struct {
    char buffer[PACKET_REAEDER_BUFFER_SIZE];
    int buffer_size;
    int data_off;
    int avail;
} PacketReader;

#define memcpyupto(dst, src, n1, n2, x) memcpy((dst), (src), ((x) = ((n1) > (n2) ? (n2) : (n1))))

SPROXYDEF int packet_reader_read_packet(int sock, PacketReader* pr, ProtoPacket* pp)
{
    int packet_off = 0;

    memset(pp, 0, sizeof(*pp));

    while (true) {
        if (!pr->avail) {
            int result = SPROXY_RECV(sock, pr->buffer + pr->buffer_size, sizeof(pr->buffer) - pr->buffer_size);

            if (result <= 0) return 1;

            pr->buffer_size += result;
            pr->avail += result;
            if (pr->buffer_size == sizeof(pr->buffer))
                pr->buffer_size = 0;
       }

        if (!packet_off) {
            pp->id = pr->buffer[pr->data_off++];
            pr->avail--;
            packet_off++;
        }

        int n;
        const int dataoff = offsetof(ProtoCWritePacket, bytes);
        int expected;
        if (pp->id == PACKET_CWRITE)
            expected = dataoff - packet_off
                + (packet_off >= dataoff ? pp->as_writep.nb :
                        0);
        else {
            size_t psz = get_packet_size(pp);
            if (psz == INT64_MAX) {
                struct sockaddr_in pn;
                socklen_t pnl = sizeof(pn);
                getpeername(sock, (struct sockaddr*)&pn, &pnl);
                fprintf(stderr, "%s received unknown packet with id %d, connection halted.\n",
                        inet_ntoa(pn.sin_addr), pp->id);
                return 1;
            }
            expected = psz - packet_off;
        }
        memcpyupto(((char*)pp) + packet_off,
                pr->buffer + pr->data_off,
                expected,
                pr->avail,
                n);
        pr->data_off += n;
        packet_off += n;
        pr->avail -= n;
        if (pr->data_off == sizeof(pr->buffer))
            pr->data_off = 0;

        if (pp->id == PACKET_CWRITE ?
                packet_off >= dataoff ?
                    (int) get_packet_size(pp) <= packet_off :
                    false :
                expected <= n)
            break;
    }

    return 0;
}

SPROXYDEF int packet_reader_is_avail(PacketReader* pr)
{
    return !!pr->avail;
}

typedef struct {
    bool nodelay;
    uint16_t maxpacket_sz;
    uint32_t buffsz;
} Options;

#define FASTDIV8(x) ((x) >> 3LLU)
#define FASTMUL64(x) ((x) << 6LLU)
#define FASTDIV64(x) ((x) >> 6LLU)
#define FASTMOD64(x) ((x) & 63LLU)

SPROXYDEF uint32_t connpool_new_cn(ConnectionPool *cp, PollPool* pp, int fd, bool async, uint32_t rbuffsz, uint32_t lbuffsz)
{
    if (!cp) return -1;

    if (cp->count >= cp->capacity) {
        cp->capacity += 128;
        void* new_cs = realloc(cp->cs,
                cp->capacity*sizeof(*cp->cs));
        if (!new_cs) {
            fprintf(stderr, "ERROR: cannot reallocate memory for the connections, connection refused.\n");
            return UINT32_MAX;
        }
        cp->cs = new_cs;
        void* new_bitmap = realloc(cp->bitmap,
                FASTDIV8(cp->capacity));
        if (!new_bitmap) {
            fprintf(stderr, "ERROR: cannot reallocate memory for the connections bitmap, connection refused.\n");
            return UINT32_MAX;
        }
        cp->bitmap = new_bitmap;
        memset(&((char*)cp->bitmap)[FASTDIV8(cp->capacity - 128)], 0, FASTDIV8(128));
    }

    char* buff = (char*) malloc(lbuffsz);
    if (!buff) {
        fprintf(stderr, "ERROR: cannot allocate memory for the connection buffer, connection refused.\n");
        return UINT32_MAX;
    }

    assert(!(cp->capacity & 63));
    uint32_t idx = 0;
    for (size_t off = 0; off < FASTDIV64(cp->capacity); off++) {
        if (cp->bitmap[off] == UINT64_MAX) continue;

        for (int i = 0; i < 64; i++) {
            if ((cp->bitmap[off] >> i) & 1) continue;
            idx = FASTMUL64(off) + i;
            cp->bitmap[off] |= 1LLU << i;
            break;
        }
        break;
    }

#ifdef _WIN32
    int opt = 1;
    ioctlsocket(fd, FIONBIO, &opt);
#else
    fcntl(fd, F_SETFL, O_NONBLOCK);
#endif

    if (pp) pollpool_append(pp, fd, async ? POLLOUT : POLLIN);
    cp->cs[idx] = (Connection) {
        .fd = fd,
        .connecting = async,
        .assoced = false,
        .closed = false,
        .rb_avail = rbuffsz,
        .lb = (Buffer) {
            .off_write = 0,
            .off_read = 0,
            .avail = lbuffsz,
            .size = lbuffsz,
            .buff = buff,
        },
    };

    cp->count++;

    return idx;
}

SPROXYDEF Connection* connpool_get_conn_by_cid(ConnectionPool *cp, uint32_t cid)
{
    if (!cp->bitmap || !((cp->bitmap[FASTDIV64(cid)] >> FASTMOD64(cid)) & 1)) {
        return NULL;
    }

    return &cp->cs[cid];
}

SPROXYDEF uint32_t connpool_get_cid_by_fd(ConnectionPool* cp, int fd)
{
    for (uint64_t i = 0, n = 0; i < cp->count; ++i, n++) {
        while (!((cp->bitmap[FASTDIV64(n)] >> FASTMOD64(n)) & 1))
            ++n;
        if (cp->cs[n].fd == fd)
            return n;
    }

    return UINT32_MAX;
}

SPROXYDEF int connpool_delete_cn2(ConnectionPool *cp, uint32_t cid)
{
    Connection *c = connpool_get_conn_by_cid(cp, cid);
    if (!c) return -1;

    cp->bitmap[FASTDIV64(cid)] &= ~(1LLU << FASTMOD64(cid));
    cp->count--;
    if (c->lb.buff) free(c->lb.buff);

    return c->fd;
}

SPROXYDEF int connpool_delete_cn(ConnectionPool *cp, uint32_t cid)
{
    int fd = connpool_delete_cn2(cp, cid);

    if (fd >= 0)
        closesocket(fd);

    return fd;
}

SPROXYDEF void connpool_new_cn2(ConnectionPool* cp, PollPool* pp, int fd, uint32_t cid, uint32_t rbuffavail, uint32_t lbuffsz)
{
    Connection* c;
    if ((c = connpool_get_conn_by_cid(cp, cid))) {
        int fd = connpool_delete_cn(cp, cid);
        pollpool_delete_fd(pp, fd);
    }

    while (cp->capacity < (cid + 1)) {
        cp->capacity += 128;
        cp->cs = realloc(cp->cs,
                cp->capacity*sizeof(*cp->cs));
        cp->bitmap = realloc(cp->bitmap,
                FASTDIV8(cp->capacity));
        memset(&((char*)cp->bitmap)[FASTDIV8(cp->capacity - 128)], 0, FASTDIV8(128));
    }

    cp->bitmap[FASTDIV64(cid)] |= 1LLU<<FASTMOD64(cid);

#ifdef _WIN32
    int opt = 1;
    ioctlsocket(fd, FIONBIO, &opt);
#else
    fcntl(fd, F_SETFL, O_NONBLOCK);
#endif

    if (pp) pollpool_append(pp, fd, POLLIN);
    cp->cs[cid] = (Connection) {
        .fd = fd,
        .connecting = false,
        .closed = false,
        .rb_avail = rbuffavail,
        .lb = (Buffer) {
            .off_write = 0,
            .off_read = 0,
            .avail = lbuffsz,
            .size = lbuffsz,
            .buff = (char*) malloc(lbuffsz),
        }
    };
    cp->count++;
}

SPROXYDEF void connpool_append_pollpool(ConnectionPool *cp, PollPool* pp, int fls)
{
    Connection *c = cp->cs;
    for (size_t i = 0; i < cp->count; ++i) {
        while ((cp->bitmap[FASTDIV64(i)] & (1LLU << FASTMOD64(i))) == 0)
            c++;
        pollpool_append(pp, c++->fd, fls);
    }
}

SPROXYDEF void usage(FILE* stream)
{
    fprintf(stream, "Usage:\n");
    fprintf(stream, "    ./sproxy [{flags}] serverside {port} {proxy address} {proxy port} [{password}]\n");
    fprintf(stream, "    ./sproxy [{flags}] proxyside  {client port} {server port} [{password}]\n");
    fprintf(stream, "  List of flags and options:\n"
            "    --no-nodelay             Disabling setting socket option NO_DELAY to all sockets.\n"
            "    --max-packet-size <num>  Setting the maximum packet data size for sending.\n"
            "    --buffer-size <bytes>    Specifies the size of local buffer. The value should be up to 4GiBs\n");
}

#define INIT_SOCK_NODELAY (1<<4)
#define INIT_SOCK_MODE(x) ((x) & ((1<<4) - 1))

enum {
    INIT_SOCK_CONNECT,
    INIT_SOCK_ACONNECT,
    INIT_SOCK_BIND,
};

SPROXYDEF int init_sock(int s, uint32_t addr, uint16_t port, int mode)
{
    int opt = !!(mode & INIT_SOCK_NODELAY);

#ifndef SOL_TCP
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&opt, sizeof(opt));
#else
    setsockopt(s, SOL_TCP, TCP_NODELAY, &opt, sizeof(opt));
#endif

    opt = 1;
    if (INIT_SOCK_MODE(mode) == INIT_SOCK_BIND) {
#ifndef _WIN32
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

        struct sockaddr_in sain = {
#ifdef _WIN32
            .sin_addr.s_addr = 0,
#else
            .sin_addr.s_addr = (in_addr_t) 0,
#endif
            .sin_port = htons(port),
            .sin_family = AF_INET
        };
        if (bind(s, (struct sockaddr*)&sain, sizeof(sain)) < 0)
            return -errno;
        listen(s, 10);
    } else {
        struct sockaddr_in sain = {
#ifdef _WIN32
            .sin_addr.s_addr = addr,
#else
            .sin_addr.s_addr = (in_addr_t) addr,
#endif
            .sin_port = htons(port),
            .sin_family = AF_INET
        };
        if (INIT_SOCK_MODE(mode) == INIT_SOCK_ACONNECT) {
#ifdef _WIN32
            int opt = 1;
            ioctlsocket(s, FIONBIO, &opt);
#else
            fcntl(s, F_SETFL, O_NONBLOCK);
#endif
        }
        if (connect(s, (struct sockaddr*)&sain, sizeof(sain)) < 0) {
#ifdef _WIN32
            int wsae = WSAGetLastError();
            return wsae == WSAEWOULDBLOCK ? 0 : -wsae;
#else
            return errno == EINPROGRESS ? 0 : -errno;
#endif
        }
    }

    return 0;
}

SPROXYDEF int parse_port(char* str) {
    char *endptr;
    int64_t p = strtoll(str, &endptr, 10);
    if (p < 0 || p > UINT16_MAX || *endptr != '\0') {
        return -1;
    }
    return p;
}

SPROXYDEF void send_packet(int sock, int id, ...)
{
    va_list va;
    va_start(va, id);

    ProtoPacket packet;

    switch (id) {
    case PACKET_LOGIN: {
        packet.as_login = (ProtoLoginPacket) {
            .remote_addr = va_arg(va, uint32_t),
            .remote_port = (uint16_t)va_arg(va, int),
        };
        char* password = va_arg(va, char*);
        ProtoLoginPacket* pl = &packet.as_login;
        memset(&pl->password, 0, sizeof(pl->password));
        if (password)
            strncpy(pl->password, password, sizeof(pl->password));
    } break;
        break;
    case PACKET_ESTABNEWC:
        packet.as_estabnewc = (ProtoEstabNewCPacket) {
            .cid = va_arg(va, uint32_t),
            .buffdata = va_arg(va, uint32_t),
        };
        break;
    case PACKET_CWRITE: {
        packet.as_writep.cid = va_arg(va, uint32_t);
        void* buffer = va_arg(va, void*);
        uint32_t n = va_arg(va, uint32_t);
        assert(n <= sizeof(packet.as_writep.bytes));

        packet.as_writep.nb = n;
        memcpy(packet.as_writep.bytes, buffer, n);
    } break;
    case PACKET_ASSOC:
        packet.as_assocp.cid = va_arg(va, uint32_t);
        break;
    case PACKET_CCLOSE:
        packet.as_closep = (ProtoCClosePacket) {
            .cid = va_arg(va, uint32_t),
        };
        break;
    case PACKET_CREAD:
        packet.as_readp = (ProtoCReadPacket) {
            .cid = va_arg(va, uint32_t),
            .buffdata = va_arg(va, uint32_t),
        };
        break;
    case PACKET_GREETING:
    case PACKET_BYE:
        break;
    default:
        assert(false && "unknown packet");
        break;
    }

    va_end(va);
    packet.id = id;
    SPROXY_SEND(sock, (const char*)&packet, get_packet_size(&packet));

#ifdef DEBUG
    printf("Sended %s (%d)\n", packet_to_str(packet.id), packet.id);

    print_packet(&packet);
#endif
}

SPROXYDEF void connpool_delete_all(ConnectionPool *cp, PollPool *pp)
{
    for (size_t i = 0, n = 0; i < cp->count; i++, n++) {
        while (!(cp->bitmap[FASTDIV64(n)] >> FASTMOD64(n))) n++;
        connpool_delete_cn(cp, n);
        if (pp) pollpool_delete_fd(pp, cp->cs[n].fd);
    }
}

SPROXYDEF void conn_append_buff(Connection* cn, const char* bf, uint32_t bc)
{
    assert(cn->lb.avail >= bc && "too many data");
    Buffer *b = &cn->lb;

    uint32_t avail = 0, ttl = 0;

    do {
        if (b->off_write <= b->off_read && b->avail)
            avail = b->size - b->off_read;
        else avail = b->off_write - b->off_read;

        uint32_t n;
        memcpyupto(&b->buff[b->off_read], &bf[ttl], bc, avail, n);
        b->avail -= n;
        b->off_read += n;
        if (b->off_read >= b->size)
            b->off_read = 0;
        bc -= n;
        ttl += n;
    } while (bc);
}

SPROXYDEF int conn_send_buff(Connection *cn, int* ttl)
{
    Buffer* b = &cn->lb;
    int avail;
    while (true) {
        if (b->off_read < b->off_write || !b->avail)
            avail = b->size - b->off_write;
        else avail = b->off_read - b->off_write;

        if (!avail) break;
        int n = SPROXY_SEND(cn->fd, &b->buff[b->off_write], avail);

        if (n < 0) {
#ifdef _WIN32
            if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
#else
            if (errno == EAGAIN) return 0;
#endif
            else return -1;
        }
        b->avail += n;
        b->off_write += n;
        if (b->off_write >= b->size)
            b->off_write = 0;
        *ttl += n;
    }

    return 1;
}

SPROXYDEF bool buffer_is_empty(Buffer b)
{
    return b.avail == b.size;
}

SPROXYDEF char* shift(int *argc, char*** argv)
{
    if (!argc) return NULL;
    (*argc)--;
    return *(*argv)++;
}

typedef struct {
    int fds[QUEUE_SIZE];
    int count;
} FdQueue;

typedef enum {
    CONNTYPE_LOCALSERVER,
    CONNTYPE_PROXY
} ConnType;

struct packetctx {
    bool handle_conns;
    int sock;
    uint16_t localserverport;
    PollPool *pp;
    ConnectionPool *cp;
    ConnType typ;
    FdQueue* fdq;
    struct pollfd* clisock_pfd;
    Options* opts;
};

typedef enum {
    PACKET_HANDLER_ERR_OK,
    PACKET_HANDLER_ERR_COULDNT_CONNECT_TO_LOCAL_SERVER,
    PACKET_HANDLER_ERR_INCORRECT_PACKET_ID,
    PACKET_HANDLER_BYE_RECEIVED
} PacketHandlerError;

SPROXYDEF int* queue_push(FdQueue* fdq)
{
    if (fdq->count == QUEUE_SIZE) return NULL;

    return &fdq->fds[fdq->count++];
}

SPROXYDEF int queue_pop(FdQueue* fdq)
{
    if (!fdq->count) return -1;

    int fd = fdq->fds[0];
    memmove(&fdq->fds[0], &fdq->fds[1], --fdq->count * sizeof(*fdq->fds));

    return fd;
}

SPROXYDEF PacketHandlerError packet_handler(const ProtoPacket* p, struct packetctx *ctx)
{
#ifdef DEBUG
    printf("Received %s (%d)\n", packet_to_str(p->id), p->id);

    print_packet(p);
#endif

    switch (p->id) {
        case PACKET_ESTABNEWC:
            if (ctx->typ == CONNTYPE_LOCALSERVER) {
                int sock = socket(AF_INET, SOCK_STREAM, 0);

                if (init_sock(sock, LOCALSERVERADDR, ctx->localserverport,
                            INIT_SOCK_ACONNECT|(ctx->opts->nodelay ? INIT_SOCK_NODELAY : 0)) < 0) {
                    closesocket(sock);
                    send_packet(ctx->sock, PACKET_ESTABNEWC, UINT32_MAX);
                    return PACKET_HANDLER_ERR_COULDNT_CONNECT_TO_LOCAL_SERVER;
                    break;
                }
                connpool_new_cn(ctx->cp, ctx->pp, sock, true, p->as_estabnewc.buffdata, ctx->opts->buffsz);
            } else if (ctx->typ == CONNTYPE_PROXY) {
                int fd = queue_pop(ctx->fdq);
                ctx->clisock_pfd->events = POLLIN;
                if (p->as_estabnewc.cid == UINT32_MAX) {
                    closesocket(fd);
                    break;
                }
                connpool_new_cn2(ctx->cp, ctx->pp, fd, p->as_estabnewc.cid, p->as_estabnewc.buffdata, ctx->opts->buffsz);
                send_packet(ctx->sock, PACKET_ASSOC, p->as_estabnewc.cid);
            } else assert(false && "unreachable");
            break;
        case PACKET_ASSOC:
            {
                Connection* c = connpool_get_conn_by_cid(ctx->cp, p->as_assocp.cid);
                if (c) c->assoced = true;
            } break;
        case PACKET_CCLOSE:
            {
                Connection* c = connpool_get_conn_by_cid(ctx->cp, p->as_closep.cid);
                if (!c || (ctx->typ == CONNTYPE_LOCALSERVER && !c->assoced)) break;
                if (buffer_is_empty(c->lb)) {
                    int fd = connpool_delete_cn(ctx->cp, p->as_readp.cid);
                    pollpool_delete_fd(ctx->pp, fd);
                } else {
                    c->closed = true;
                    pollpool_get_pfd_by_fd(ctx->pp, c->fd)->events |= POLLOUT;
                }
            } break;
        case PACKET_CREAD:
            {
                Connection* cn = connpool_get_conn_by_cid(ctx->cp, p->as_readp.cid);
                if (!cn || (ctx->typ == CONNTYPE_LOCALSERVER && !cn->assoced)) break;

                cn->rb_avail += p->as_readp.buffdata;
                if (cn->rb_avail > REMOTE_CONNECTION_BUFFER_THRESHOLD) pollpool_get_pfd_by_fd(ctx->pp, cn->fd)->events |= POLLIN;
            } break;
        case PACKET_CWRITE:
            {
                Connection* cn = connpool_get_conn_by_cid(ctx->cp, p->as_readp.cid);
                if (!cn || (ctx->typ == CONNTYPE_LOCALSERVER && !cn->assoced)) break;

                conn_append_buff(cn, p->as_writep.bytes, p->as_writep.nb);
                pollpool_get_pfd_by_fd(ctx->pp, cn->fd)->events |= POLLOUT;
            } break;

        case PACKET_BYE:
            if (ctx->typ == CONNTYPE_LOCALSERVER) {
                ctx->handle_conns = false;
            } return PACKET_HANDLER_BYE_RECEIVED;
        case PACKET_LOGIN:
        case PACKET_GREETING:
        default:
            return PACKET_HANDLER_ERR_INCORRECT_PACKET_ID;
    }

    return PACKET_HANDLER_ERR_OK;
}

SPROXYDEF void reconnect(struct packetctx* ctx, int addr, int port)
{
    printf("Connection losed: reconnecting...\n");

    closesocket(ctx->sock);
    ctx->sock = socket(AF_INET, SOCK_STREAM, 0);

    while (true) {
        if (init_sock(ctx->sock, addr,
                    port, INIT_SOCK_CONNECT|(ctx->opts->nodelay
                        ? INIT_SOCK_NODELAY : 0)) == 0) break;

        sleep(10);
    }
}

int main(int argc, char** argv)
{
    char* progname = shift(&argc, &argv);

    Options options = {
        .nodelay = true,
        .maxpacket_sz = sizeof(((ProtoCWritePacket*)0)->bytes),
        .buffsz = DEFAULT_CONNECTION_BUFFER_SIZE
    };

    while (argv[0] && memcmp(argv[0], "--", 2) == 0) {
        char *arg = shift(&argc, &argv);
        if (!arg) {
            usage(stderr);
            return 1;
        }
        if (strcmp(arg, "--no-nodelay") == 0)
            options.nodelay = false;
        else if (strcmp(arg, "--max-packet-size") == 0) {
            arg = shift(&argc, &argv);
            if (!arg) {
novalopt:
                fprintf(stderr, "ERROR: argument for option was not provided.\n");
                exit(1);
            }
            int opt = atoi(arg);
            if (opt <= 0 || opt > (int) sizeof(((ProtoCWritePacket*)0)->bytes)) {
                fprintf(stderr, "ERROR: incorrect max packet size, the value should be between 0 and %" PRIu64 ".\n", sizeof(((ProtoCWritePacket*)0)->bytes) + 1);
                exit(1);
            }
            options.maxpacket_sz = opt;
        } else if (strcmp(arg, "--buffer-size") == 0) {
            arg = shift(&argc, &argv);
            if (!arg) goto novalopt;

            int64_t opt = atoll(arg);
            if (opt <= 0 || opt > UINT32_MAX) {
                fprintf(stderr, "ERROR: incorrect the buffer size value.\n");
                exit(1);
            }
            options.buffsz = opt;
        } else {
            fprintf(stderr, "ERROR: unknown flag `%s`\n", arg);
            exit(1);
        }
    }

    char* mode = shift(&argc, &argv);
    if (!mode) {
        usage(stderr);
        return 1;
    }

#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#else
    WSAStartup(MAKEWORD(2, 2), (WSADATA[]){0});
#endif
    if (strcmp(mode, "serverside") == 0) {
        char* args[4] = {NULL};
        for (int i = 0; i < 4; ++i)
            args[i] = shift(&argc, &argv);

        uint16_t pport, lsport;
        uint32_t caddr;

        PARSE_PORT(args[0], lsport, "local server port");

        if (!args[1]) {
            fprintf(stderr, "%s: ERR: proxy address was not provided\n", progname);
            return 1;
        }

        int result = inet_pton(AF_INET, args[1], &caddr);
        if (!result) {
            fprintf(stderr, "%s: ERR: incorrect addr `%s`\n", progname, args[1]);
            return 1;
        }

        PARSE_PORT(args[2], pport, "proxy port");

        int psock = socket(AF_INET, SOCK_STREAM, 0);

        if (init_sock(psock, caddr, pport, INIT_SOCK_CONNECT|(options.nodelay ? INIT_SOCK_NODELAY : 0)) < 0) {
            fprintf(stderr, "%s: ERR: could not connect: %s\n",
                    progname, strerror(errno));
            return 1;
        }

login:
        send_packet(psock, PACKET_LOGIN, caddr, pport, args[3]);

        ProtoPacket packet;
        PacketReader pr = {0};
        if (packet_reader_read_packet(psock, &pr, &packet)) {
            fprintf(stderr, "%s: ERR: connection losed.\n",
                    progname);
            exit(1);
        }

        if (packet.id != PACKET_GREETING) {
            fprintf(stderr, "%s: ERR: proxy did not greet me ='(\n",
                    progname);
            return 1;
        }

        PollPool pp = {0};
        ConnectionPool cp = {0};
        pollpool_append(&pp, psock, POLLIN);
        struct packetctx pctx = {
            .sock = psock,
            .handle_conns = true,
            .localserverport = lsport,
            .pp = &pp,
            .cp = &cp,
            .typ = CONNTYPE_LOCALSERVER,
            .opts = &options
        };

        while (pctx.handle_conns) {
            if (!packet_reader_is_avail(&pr))
                poll(pp.pfds, pp.count, -1);

            for (size_t i = 0; i < pp.count; ++i) {
                struct pollfd *currentpoll = &pp.pfds[i];
                if (currentpoll->fd == psock && ((currentpoll->revents & POLLIN) || packet_reader_is_avail(&pr))) {
                    currentpoll->revents = 0;
                    do {
                        if (packet_reader_read_packet(psock, &pr, &packet)) {
                            connpool_delete_all(&cp, &pp);
                            reconnect(&pctx, caddr, pport);
                            goto login;
                        }
                        int phe = packet_handler(&packet, &pctx);
                        if (phe == PACKET_HANDLER_BYE_RECEIVED
                                || phe == PACKET_HANDLER_ERR_INCORRECT_PACKET_ID) {
                            pctx.handle_conns = false;
                            break;
                        }
                    } while (packet_reader_is_avail(&pr) && packet.id != PACKET_CWRITE);
                    continue;
                }
                if (currentpoll->revents & POLLIN) {
                    uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                    if (cid == UINT32_MAX) {
                        closesocket(currentpoll->fd);
                        pollpool_delete_fd(&pp, currentpoll->fd);
                    } else {
                        Connection *c = connpool_get_conn_by_cid(&cp, cid);
                        char data[sizeof(((ProtoCWritePacket*)0)->bytes)];
                        int inb = MIN(options.maxpacket_sz, c->rb_avail);
                        int nb = SPROXY_RECV(currentpoll->fd, data, inb);
                        if (nb <= 0 || (c->closed && buffer_is_empty(c->lb))) {
                            send_packet(psock, PACKET_CCLOSE, cid);
                            connpool_delete_cn(&cp, cid);
                            pollpool_delete_fd(&pp, currentpoll->fd);
                            continue;
                        }
                        send_packet(psock, PACKET_CWRITE, cid, data, nb);

                        c->rb_avail -= nb;
                        if (c->rb_avail < REMOTE_CONNECTION_BUFFER_THRESHOLD)
                            currentpoll->events &= ~POLLIN;
                        currentpoll->revents = 0;
                    }
                } else if (currentpoll->revents & POLLOUT) {
                    uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                    if (cid == UINT32_MAX) {
                        closesocket(currentpoll->fd);
                        pollpool_delete_fd(&pp, currentpoll->fd);
                        continue;
                    }
                    currentpoll->revents = 0;
                    Connection* c = connpool_get_conn_by_cid(&cp, cid);
                    if (c->connecting) {
                        c->connecting = false;
                        send_packet(psock, PACKET_ESTABNEWC, cid, c->lb.avail);
                        currentpoll->events = POLLIN;
                        continue;
                    }
                    int ttl = 0;
                    int n = conn_send_buff(c, &ttl);
                    if (n < 0 || (c->closed && buffer_is_empty(c->lb))) {
                        connpool_delete_cn(&cp, cid);
                        send_packet(psock, PACKET_CCLOSE, cid);
                        pollpool_delete_fd(&pp, currentpoll->fd);
                    } else if (!c->closed) {
                        if (n) currentpoll->events &= ~POLLOUT;
                        send_packet(psock, PACKET_CREAD, cid, ttl);
                    }
                } else if (currentpoll->revents) {
                    if (currentpoll->fd == psock) {
                        connpool_delete_all(&cp, &pp);
                        reconnect(&pctx, caddr, pport);
                        goto login;
                    }
                    uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                    if (cid == UINT32_MAX) closesocket(currentpoll->fd);
                    else {
                        connpool_delete_cn(&cp, cid);
                        send_packet(psock, PACKET_CCLOSE, cid);
                    }
                    pollpool_delete_fd(&pp, currentpoll->fd);
                }
            }
        }
    } else if (strcmp(mode, "proxyside") == 0) {
        char* args[3] = {NULL};
        for (int i = 0; i < 3; ++i)
            args[i] = shift(&argc, &argv);

        uint16_t cliport, serport;
        PARSE_PORT(args[0], cliport, "client port");
        PARSE_PORT(args[1], serport, "port for external server");

        int clisock = socket(AF_INET, SOCK_STREAM, 0);
        if (init_sock(clisock, 0, cliport, INIT_SOCK_BIND) < 0) {
            goto init_bind_err;
        }

        while (true) {
            int essockl = socket(AF_INET, SOCK_STREAM, 0);
            if (init_sock(essockl, 0, serport, INIT_SOCK_BIND) < 0) {
init_bind_err:
                fprintf(stderr, "%s: ERR: could not bind: %s.\n",
                        progname, strerror(errno));
                exit(1);
            }

            int essock = accept(essockl, NULL, NULL);
            closesocket(essockl);

            PacketReader pr = {0};
            ProtoPacket packet = {0};
            char passwd[PASSWD_LEN];
            memset(passwd, 0, sizeof(passwd));
            if (args[2]) strcpy(passwd, args[2]);
            if (packet_reader_read_packet(essock, &pr, &packet) ||
                    packet.id != PACKET_LOGIN ||
                    memcmp(packet.as_login.password, passwd, PASSWD_LEN) != 0) {
                closesocket(essock);
                continue;
            }

            send_packet(essock, PACKET_GREETING);

            ConnectionPool cp = {0};
            PollPool pp = {0};
            pollpool_append(&pp, essock, POLLIN);

            struct pollfd* clisock_pfd = pollpool_append(&pp, clisock, POLLIN);
            FdQueue queue = {0};

            struct packetctx pctx = {
                .sock = essock,
                .pp = &pp,
                .cp = &cp,
                .typ = CONNTYPE_PROXY,
                .fdq = &queue,
                .clisock_pfd = clisock_pfd,
                .handle_conns = true,
                .opts = &options
            };

            while (pctx.handle_conns) {
                if (!packet_reader_is_avail(&pr))
                    poll(pp.pfds, pp.count, -1);

                for (size_t i = 0; i < pp.count; ++i) {
                    struct pollfd *currentpoll = &pp.pfds[i];
                    if (currentpoll->fd == clisock && (currentpoll->revents & POLLIN)) {
                        currentpoll->revents = 0;
                        int* fd = queue_push(&queue);
                        if (fd) {
                            *fd = accept(clisock, NULL, NULL);
                            send_packet(essock, PACKET_ESTABNEWC, 0, options.buffsz);
                        } else currentpoll->events = 0;
                        continue;
                    }
                    if (currentpoll->fd == essock && ((currentpoll->revents & POLLIN) || packet_reader_is_avail(&pr))) {
                        currentpoll->revents = 0;
                        do {
                            if (packet_reader_read_packet(essock, &pr, &packet)) {
                                pctx.handle_conns = false;
                                break;
                            }
                            int phe = packet_handler(&packet, &pctx);
                            if (phe == PACKET_HANDLER_BYE_RECEIVED
                                    || phe == PACKET_HANDLER_ERR_INCORRECT_PACKET_ID)
                                break;
                        } while (packet_reader_is_avail(&pr) && packet.id != PACKET_CWRITE);
                    }
                    if (currentpoll->revents & POLLIN) {
                        uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                        if (cid == UINT32_MAX) {
                            pollpool_delete_fd(&pp, currentpoll->fd);
                            closesocket(currentpoll->fd);
                        } else {
                            Connection *c = connpool_get_conn_by_cid(&cp, cid);

                            char data[sizeof(((ProtoCWritePacket*)0)->bytes)];
                            int inb = MIN(options.maxpacket_sz, c->rb_avail);
                            int nb = SPROXY_RECV(currentpoll->fd, data, inb);

                            currentpoll->revents = 0;
                            if (nb <= 0) {
                                send_packet(essock, PACKET_CCLOSE, cid);
                                connpool_delete_cn(&cp, cid);
                                pollpool_delete_fd(&pp, currentpoll->fd);
                                continue;
                            }
                            send_packet(essock, PACKET_CWRITE, cid, data, nb);

                            c->rb_avail -= nb;
                            if (c->rb_avail < REMOTE_CONNECTION_BUFFER_THRESHOLD)
                                currentpoll->events &= ~POLLIN;

                        }
                    } else if (currentpoll->revents & POLLOUT) {
                        uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                        if (cid == UINT32_MAX) {
                            closesocket(currentpoll->fd);
                            pollpool_delete_fd(&pp, currentpoll->fd);
                            continue;
                        }
                        currentpoll->revents = 0;
                        Connection* c = connpool_get_conn_by_cid(&cp, cid);
                        int ttl = 0;
                        int n = conn_send_buff(c, &ttl);
                        if (n < 0 || (c->closed && buffer_is_empty(c->lb))) {
                            connpool_delete_cn(&cp, cid);
                            send_packet(essock, PACKET_CCLOSE, cid);
                            pollpool_delete_fd(&pp, currentpoll->fd);
                        } else if (!c->closed) {
                            if (n) currentpoll->events &= ~POLLOUT;
                            send_packet(essock, PACKET_CREAD, cid, ttl);
                        }
                    } else if (currentpoll->revents) {
                        uint32_t cid = connpool_get_cid_by_fd(&cp, currentpoll->fd);
                        if (cid == UINT32_MAX)
                            closesocket(currentpoll->fd);
                        else {
                            connpool_delete_cn(&cp, cid);
                            send_packet(essock, PACKET_CCLOSE, cid);
                        }
                        pollpool_delete_fd(&pp, currentpoll->fd);
                    }
                }
            }

            connpool_delete_all(&cp, &pp);

            for (int fd = queue_pop(&queue); fd != -1; fd = queue_pop(&queue)) {
                close(fd);
            }

            free(pp.pfds);
            free(cp.cs);
            free(cp.bitmap);

            closesocket(essock);
        }
    } else {
        fprintf(stderr, "%s: ERR: Unknown mode `%s`\n", progname, mode);
        return 1;
    }

    return 0;
}
