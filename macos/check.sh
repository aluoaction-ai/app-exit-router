#!/bin/bash
set -eu
cd "$(dirname "$0")"
mkdir -p out
bash -n scripts/exclusive_takeover.sh
grep -q 'LC_ALL=en_US.UTF-8' scripts/exclusive_takeover.sh
grep -q 'launchctl disable' scripts/exclusive_takeover.sh
swiftc -target arm64-apple-macos13.0 -import-objc-header Owner.h Relay.swift Handshake.swift Router.swift yulan/RuntimeEnv.swift yulan/AuditLog.swift yulan/Upstream.swift yulan/Resident.swift yulan/Vault.swift yulan/Reconnect.swift yulan/AutoUpdater.swift yulan/MacUpdate.swift yulan/Bridge.swift yulan/Protection.swift yulan/GroupGuard.swift yulan/Discovery.swift yulan/RouteProbe.swift yulan/Online.swift yulan/Observe.swift yulan/Session.swift yulan/Manual.swift yulan/Continuity.swift yulan/Exclusive.swift yulan/Takeover.swift yulan/Domestic.swift Checks.swift -o out/Quark
/usr/bin/ruby -rsocket -e '
servers=[36782,36783,36785].map{|port| TCPServer.new("127.0.0.1",port)}
servers.each_with_index.map{|server,i| Thread.new {
 loop do
   client=server.accept
   begin
     first=client.gets
     while line=client.gets
       break if line.strip.empty?
     end
     if first.to_s.start_with?("CONNECT ")
       if first.to_s.include?("example.invalid:0 ")
         client.write("HTTP/1.1 400 Bad Request\r\nProxy-Agent: MockProxy/1.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
         next
       end
       client.write("HTTP/1.1 200 Connection established\r\n\r\n")
       while line=client.gets
         break if line.strip.empty?
       end
     elsif first.to_s.start_with?("GET / ")
       client.write("HTTP/1.1 400 Bad Request\r\nProxy-Agent: MockProxy/1.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
       next
     elsif first.to_s.include?("http://example.invalid:0/")
       client.write("HTTP/1.1 502 Bad Gateway\r\nProxy-Agent: MockProxy/1.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
       next
     end
     client.write("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nMOCK-"+%w[JP US SG][i])
   rescue IOError,SystemCallError
   ensure
     client.close
   end
 end
}}.each(&:join)
' &
mock=$!
trap 'kill "$mock" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$mock"
ROUTER_TEST_PORT="${ROUTER_TEST_PORT:-36792}" out/Quark "$1" --isolated-tests
