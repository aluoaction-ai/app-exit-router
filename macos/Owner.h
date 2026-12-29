#include <errno.h>
#include <string.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <unistd.h>

// Fast <0.1ms check whether a same-UID child PID owns a listening TCP socket on `port`.
// Returns 1 if listening, 0 if not listening, or -1 on EPERM / allocation error.
static inline int pidOwnsListeningPort(pid_t pid, int port) {
    if (pid <= 0 || port <= 0 || port > 65535) return 0;
    int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0 || size > 16777216) return (errno == EPERM) ? -1 : 0;
    size += (int)sizeof(struct proc_fdinfo) * 32;
    struct proc_fdinfo *fds = malloc((size_t)size);
    if (!fds) return -1;
    int actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, size);
    if (actual <= 0) {
        int err = errno;
        free(fds);
        return (err == EPERM) ? -1 : 0;
    }
    int count = actual / (int)sizeof(*fds);
    int matched = 0;
    for (int j = 0; j < count; j++) {
        if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo fd;
        if (proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &fd, sizeof(fd)) != sizeof(fd)) continue;
        if (fd.psi.soi_kind != SOCKINFO_TCP) continue;
        if (fd.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
        struct in_sockinfo *s = &fd.psi.soi_proto.pri_tcp.tcpsi_ini;
        if (ntohs(s->insi_lport) == (uint16_t)port) {
            matched = 1;
            break;
        }
    }
    free(fds);
    return matched;
}

// Match both ends of the accepted loopback TCP connection, for our own uid only.
static inline int ownerPath(int client,int server,char *out,int capacity) {
    int bytes=proc_listpids(PROC_UID_ONLY,getuid(),NULL,0);
    if(bytes<=0 || bytes>16777216) return 0;
    bytes+=4096;
    pid_t *ids=malloc(bytes);
    if(!ids) return 0;
    int n=proc_listpids(PROC_UID_ONLY,getuid(),ids,bytes)/(int)sizeof(pid_t);
    int found=0;
    for(int i=n-1;i>=0 && !found;--i){
        pid_t pid=ids[i];
        if(pid<=0) continue;
        int size=proc_pidinfo(pid,PROC_PIDLISTFDS,0,NULL,0);
        if(size<=0 || size>16777216) continue;
        size+=sizeof(struct proc_fdinfo)*32;
        struct proc_fdinfo *fds=malloc(size);
        if(!fds) break;
        int count=proc_pidinfo(pid,PROC_PIDLISTFDS,0,fds,size)/(int)sizeof(*fds);
        for(int j=0;j<count;j++){
            if(fds[j].proc_fdtype!=PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo fd;
            if(proc_pidfdinfo(pid,fds[j].proc_fd,PROC_PIDFDSOCKETINFO,&fd,sizeof(fd))!=sizeof(fd)) continue;
            if(fd.psi.soi_kind!=SOCKINFO_TCP) continue;
            struct in_sockinfo *s=&fd.psi.soi_proto.pri_tcp.tcpsi_ini;
            if(ntohs(s->insi_lport)!=client || ntohs(s->insi_fport)!=server) continue;
            if(s->insi_laddr.ina_46.i46a_addr4.s_addr!=htonl(INADDR_LOOPBACK) ||
               s->insi_faddr.ina_46.i46a_addr4.s_addr!=htonl(INADDR_LOOPBACK)) continue;
            found=proc_pidpath(pid,out,capacity)>0 ? pid : 0;
            break;
        }
        free(fds);
    }
    free(ids);
    return found;
}

#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>
// Local-only, nonblocking. Require a root-owned socket and peer.
static inline pid_t routerControlPID(void) {
    struct sockaddr_un addr = {0};
    addr.sun_family=AF_UNIX;
    addr.sun_len=sizeof(addr);
    strlcpy(addr.sun_path,"/tmp/verge/verge-mihomo.sock",sizeof(addr.sun_path));
    struct stat st;
    if(lstat(addr.sun_path,&st) || !S_ISSOCK(st.st_mode) || st.st_uid!=0) return 0;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0) return 0;
    pid_t pid=0;
    socklen_t size=sizeof(pid);
    uid_t uid;
    gid_t gid;
    if(fcntl(fd,F_SETFL,O_NONBLOCK)==0 && connect(fd,(struct sockaddr*)&addr,sizeof(addr))==0 &&
       getpeereid(fd,&uid,&gid)==0 && uid==0) {
        if(getsockopt(fd,SOL_LOCAL,LOCAL_PEERPID,&pid,&size)!=0) pid=0;
    }
    close(fd);
    return pid;
}
