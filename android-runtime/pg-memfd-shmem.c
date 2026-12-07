#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Android 17 (API 37) replacement for Termux libandroid-shmem.so.
 *
 * On Android 17, direct open("/dev/ashmem", O_RDWR) fails with EACCES.
 * Termux's libandroid-shmem.so holds its internal pthread mutex during
 * shmget() and falls through to connecting to its own listener thread on
 * failure, causing a deterministic self-deadlock inside `postgres --check`
 * during `initdb` and server startup.
 *
 * This library replaces SysV shmget/shmat/shmdt/shmctl (and Termux's
 * libandroid_* aliases) with lock-free-of-threads memfd_create(2) +
 * mmap(MAP_SHARED) + flock(2) key interlocks.
 *
 * Build in Termux:
 *   clang -shared -fPIC -O2 pg-memfd-shmem.c -o libpg-memfd-shmem.so -lpthread
 *
 * Use with PostgreSQL (with shared_memory_type=mmap, dynamic_shared_memory_type=mmap):
 *   LD_PRELOAD=$HOME/libpg-memfd-shmem.so initdb ...
 *   LD_PRELOAD=$HOME/libpg-memfd-shmem.so pg_ctl ... start
 */

#define MAX_SEGS 64

struct seg {
    int used;
    int id;
    key_t key;
    size_t size;
    int fd;
    int lockfd;
    void *addr;
    int nattch;
};

static struct seg segs[MAX_SEGS];
static int next_id = 1000;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static int make_memfd(size_t size) {
    int fd = (int)syscall(__NR_memfd_create, "pg_shm", 0);
    if (fd < 0) return -1;
    if (size == 0) size = 4096;
    if (ftruncate(fd, (off_t)size) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static void lock_path(key_t key, char *buf, size_t n) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/data/data/com.termux/files/usr/tmp";
    snprintf(buf, n, "%s/pgshm_key_%lld.lock", tmp, (long long)key);
}

int libandroid_shmget(key_t key, size_t size, int shmflg) {
    pthread_mutex_lock(&mu);
    if (key != IPC_PRIVATE) {
        for (int i = 0; i < MAX_SEGS; i++) {
            if (segs[i].used && segs[i].key == key) {
                if ((shmflg & IPC_CREAT) && (shmflg & IPC_EXCL)) {
                    pthread_mutex_unlock(&mu);
                    errno = EEXIST;
                    return -1;
                }
                int id = segs[i].id;
                pthread_mutex_unlock(&mu);
                return id;
            }
        }
        if (!(shmflg & IPC_CREAT)) {
            char p[256];
            lock_path(key, p, sizeof(p));
            int lfd = open(p, O_RDWR | O_CLOEXEC);
            if (lfd < 0) {
                pthread_mutex_unlock(&mu);
                errno = ENOENT;
                return -1;
            }
            if (flock(lfd, LOCK_EX | LOCK_NB) == 0) {
                flock(lfd, LOCK_UN);
                close(lfd);
                unlink(p);
                pthread_mutex_unlock(&mu);
                errno = ENOENT;
                return -1;
            }
            close(lfd);
            pthread_mutex_unlock(&mu);
            errno = EACCES;
            return -1;
        }
    }

    int slot = -1;
    for (int i = 0; i < MAX_SEGS; i++) {
        if (!segs[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&mu);
        errno = ENOSPC;
        return -1;
    }

    int lfd = -1;
    if (key != IPC_PRIVATE) {
        char p[256];
        lock_path(key, p, sizeof(p));
        lfd = open(p, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        if (lfd >= 0 && flock(lfd, LOCK_EX | LOCK_NB) != 0) {
            close(lfd);
            pthread_mutex_unlock(&mu);
            errno = EEXIST;
            return -1;
        }
    }

    int fd = make_memfd(size);
    if (fd < 0) {
        int e = errno;
        if (lfd >= 0) close(lfd);
        pthread_mutex_unlock(&mu);
        errno = e;
        return -1;
    }

    int id = next_id++;
    segs[slot].used = 1;
    segs[slot].id = id;
    segs[slot].key = key;
    segs[slot].size = size ? size : 4096;
    segs[slot].fd = fd;
    segs[slot].lockfd = lfd;
    segs[slot].addr = NULL;
    segs[slot].nattch = 0;
    pthread_mutex_unlock(&mu);
    return id;
}

void *libandroid_shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;
    pthread_mutex_lock(&mu);
    for (int i = 0; i < MAX_SEGS; i++) {
        if (segs[i].used && segs[i].id == shmid) {
            int prot = (shmflg & SHM_RDONLY) ? PROT_READ : (PROT_READ | PROT_WRITE);
            void *p = mmap(NULL, segs[i].size, prot, MAP_SHARED, segs[i].fd, 0);
            if (p == MAP_FAILED) {
                int e = errno;
                pthread_mutex_unlock(&mu);
                errno = e;
                return (void *)-1;
            }
            segs[i].addr = p;
            segs[i].nattch++;
            pthread_mutex_unlock(&mu);
            return p;
        }
    }
    pthread_mutex_unlock(&mu);
    errno = EINVAL;
    return (void *)-1;
}

int libandroid_shmdt(const void *shmaddr) {
    pthread_mutex_lock(&mu);
    for (int i = 0; i < MAX_SEGS; i++) {
        if (segs[i].used && segs[i].addr == shmaddr) {
            munmap((void *)shmaddr, segs[i].size);
            if (segs[i].nattch > 0) segs[i].nattch--;
            segs[i].addr = NULL;
            pthread_mutex_unlock(&mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&mu);
    return 0;
}

int libandroid_shmctl(int shmid, int cmd, struct shmid_ds *buf) {
    pthread_mutex_lock(&mu);
    for (int i = 0; i < MAX_SEGS; i++) {
        if (segs[i].used && segs[i].id == shmid) {
            if (cmd == IPC_STAT && buf) {
                memset(buf, 0, sizeof(*buf));
                buf->shm_segsz = segs[i].size;
                buf->shm_nattch = segs[i].nattch;
                buf->shm_cpid = getpid();
                buf->shm_lpid = getpid();
                pthread_mutex_unlock(&mu);
                return 0;
            }
            if (cmd == IPC_RMID) {
                if (segs[i].fd >= 0) close(segs[i].fd);
                if (segs[i].lockfd >= 0) {
                    char p[256];
                    lock_path(segs[i].key, p, sizeof(p));
                    flock(segs[i].lockfd, LOCK_UN);
                    close(segs[i].lockfd);
                    unlink(p);
                }
                segs[i].used = 0;
                pthread_mutex_unlock(&mu);
                return 0;
            }
            pthread_mutex_unlock(&mu);
            return 0;
        }
    }
    pthread_mutex_unlock(&mu);
    errno = EINVAL;
    return -1;
}

#undef shmget
#undef shmat
#undef shmdt
#undef shmctl
int shmget(key_t k, size_t s, int f) { return libandroid_shmget(k, s, f); }
void *shmat(int id, const void *a, int f) { return libandroid_shmat(id, a, f); }
int shmdt(const void *a) { return libandroid_shmdt(a); }
int shmctl(int id, int c, struct shmid_ds *b) { return libandroid_shmctl(id, c, b); }
