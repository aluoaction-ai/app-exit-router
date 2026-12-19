#include <libproc.h>
#include <sys/proc_info.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <unistd.h>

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
            found=proc_pidpath(pid,out,capacity)>0;
            break;
        }
        free(fds);
    }
    free(ids);
    return found;
}
