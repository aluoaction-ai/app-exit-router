// Route fixture for process-name rules. It never launches a client or uses its credentials.
// Only two HTTPS destinations, no redirects, no proxy bypass or user curl configuration.
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>

static char body[16384];
static size_t used;
static size_t collect(char *data, size_t size, size_t count, void *unused) {
    if (size != 1 || count > sizeof(body) - used) return 0;
    memcpy(body + used, data, count);
    used += count;
    return count;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int port = atoi(argv[1]);
    if (port < 1024 || port > 65535) return 2;
    const char *url = !strcmp(argv[2],"4") ? "https://ipinfo.io/json" :
                      !strcmp(argv[2],"6") ? "https://v6.ipinfo.io/json" : NULL;
    if (!url) return 2;
    alarm(15);
    char proxy[48];
    snprintf(proxy,sizeof(proxy),"http://127.0.0.1:%d",port);
    CURL *c = curl_easy_init();
    if (!c) return 3;
    if (curl_easy_setopt(c,CURLOPT_URL,url) ||
        curl_easy_setopt(c,CURLOPT_PROXY,proxy) ||
        curl_easy_setopt(c,CURLOPT_NOPROXY,"") ||
        curl_easy_setopt(c,CURLOPT_TIMEOUT,8L) ||
        curl_easy_setopt(c,CURLOPT_WRITEFUNCTION,collect) ||
        curl_easy_perform(c)) return 4;
    long status=0, local=0;
    if (curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&status) || status!=200 ||
        curl_easy_getinfo(c,CURLINFO_LOCAL_PORT,&local) || !local) return 5;
    printf("%ld\n",local);
    fflush(stdout);
    // Keep the tunnel open until the caller attributes its source port to the active policy.
    if (getchar()!='1') return 6;
    fwrite(body,1,used,stdout);
    curl_easy_cleanup(c);
    return 0;
}
