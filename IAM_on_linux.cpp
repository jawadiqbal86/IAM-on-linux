// IAM - use all network adapters at once through one virtual interface (Linux, C++17, no libraries).
//
//   apps --> IAM virtual adapter (TUN, takes the default route) --> IAM program --> raw socket on ONE real adapter --> internet
//   apps <-- IAM virtual adapter <-- IAM program (maps the reply back) <-- packet socket on that adapter <-- internet
//
// Each new connection (flow) goes to the least busy adapter: its source address/port are rewritten to the
// adapter's (a small NAT) and it stays there. Many connections together add up the speed of all adapters.
//
// Build: make      Run: sudo ./IAM [-i eth0,wlan0:2] [-v] [--list]      Stop: Ctrl+C (everything is undone)
// Needs: root, iproute2 (ip) and iptables at run time.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>
using namespace std;

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

static const unsigned PLO = 61000, PHI = 65535;  // ports we use on the adapters
static const char* const TUNNAME = "IAM";
static volatile sig_atomic_t quit = 0;
static bool verbose = false;

// ---- small helpers
static int64_t now_ms() { return chrono::duration_cast<chrono::milliseconds>(chrono::steady_clock::now().time_since_epoch()).count(); }
static u16 r16(const u8* p) { return u16(p[0] << 8 | p[1]); }
static u32 r32(const u8* p) { return u32(p[0]) << 24 | u32(p[1]) << 16 | u32(p[2]) << 8 | p[3]; }
static void w16(u8* p, u16 v) { p[0] = v >> 8; p[1] = v; }
static void w32(u8* p, u32 v) { w16(p, v >> 16); w16(p + 2, v); }
static string ipstr(u32 a) { in_addr x; x.s_addr = htonl(a); char b[16]; inet_ntop(AF_INET, &x, b, sizeof b); return b; }

static void say(const char* f, ...) __attribute__((format(printf, 1, 2)));
static void say(const char* f, ...) {
    va_list a; va_start(a, f);
    fputs("IAM: ", stderr); vfprintf(stderr, f, a); fputc('\n', stderr);
    va_end(a);
}

static int run(vector<string> args, bool quiet = true) {  // run a command without a shell; returns its exit status
    vector<char*> v;
    for (auto& s : args) v.push_back(&s[0]);
    v.push_back(nullptr);
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        if (quiet) { int n = open("/dev/null", O_WRONLY); dup2(n, 1); dup2(n, 2); }
        execvp(v[0], v.data());
        _exit(127);
    }
    int st = 0;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

// ---- packets: parse, and fix checksums after we change addresses/ports
struct Pkt { u8 *d, *t; size_t tot, ihl, tlen; u8 proto; };  // d = IP header, t = TCP/UDP/ICMP header

static bool parse(u8* d, size_t n, Pkt& p) {  // IPv4 TCP/UDP/ICMP only; fragments are refused
    if (n < 20 || d[0] >> 4 != 4) return false;
    size_t ihl = (d[0] & 15) * 4, tot = r16(d + 2);
    if (ihl < 20 || tot < ihl || tot > n || (r16(d + 6) & 0x3fff)) return false;
    p = {d, d + ihl, tot, ihl, tot - ihl, d[9]};
    return p.tlen >= (p.proto == 6 ? 20u : p.proto == 17 || p.proto == 1 ? 8u : ~0u);
}

static void csum(Pkt& p) {
    auto sum = [](const u8* b, size_t n, u32 a) { for (size_t i = 0; i + 1 < n; i += 2) a += b[i] << 8 | b[i + 1]; if (n & 1) a += b[n - 1] << 8; return a; };
    auto fin = [](u32 a) { while (a >> 16) a = (a & 0xffff) + (a >> 16); return u16(~a); };
    u32 s = r32(p.d + 12), t = r32(p.d + 16), ps = (s >> 16) + (s & 0xffff) + (t >> 16) + (t & 0xffff) + p.proto + p.tlen;
    w16(p.d + 10, 0); w16(p.d + 10, fin(sum(p.d, p.ihl, 0)));
    if (p.proto == 6) { w16(p.t + 16, 0); w16(p.t + 16, fin(sum(p.t, p.tlen, ps))); }
    else if (p.proto == 17 && r16(p.t + 6)) { w16(p.t + 6, 0); u16 c = fin(sum(p.t, p.tlen, ps)); w16(p.t + 6, c ? c : 0xffff); }
    else if (p.proto == 1) { w16(p.t + 2, 0); w16(p.t + 2, fin(sum(p.t, p.tlen, 0))); }
}

// ---- state
struct Adapter {
    string name; u32 ip = 0; int mtu = 1500, idx = 0, raw = -1, pkt = -1, fails = 0; double weight = 1; bool up = false;
    int64_t bad = 0;  // avoid this adapter until then
    size_t flows = 0; u64 served = 0, bytes = 0, mark = 0;
};
struct Flow { u32 sip, dip; u16 sport, dport, np; u8 proto; int ad; int64_t last, syn; bool replied, fin_out, fin_in, rst; };
typedef pair<u64, u64> Key;
static Key key(u32 s, u32 d, u16 sp, u16 dp, u8 pr) { return {u64(s) << 32 | d, u64(sp) << 24 | u64(dp) << 8 | pr}; }
static u32 rk(int ad, u8 pr, u16 port) { return u32(ad) << 24 | u32(pr) << 16 | port; }  // (adapter, protocol, our port)

static vector<Adapter> ads;
static map<Key, Flow> flows;
static unordered_map<u32, Flow*> rev;  // reply lookup: our port on an adapter -> flow
static int tunfd = -1, ctl = -1, tun_mtu = 1500;
static u16 cursor = PLO;

// ---- adapters
static bool ifinfo(const string& n, u32& ip, int& mtu) {  // true if the interface is up and has an IPv4 address
    bool ok = false;
    ifaddrs* l;
    if (getifaddrs(&l) == 0) {
        for (ifaddrs* i = l; i; i = i->ifa_next)
            if (n == i->ifa_name && i->ifa_addr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING)) {
                ip = ntohl(((sockaddr_in*)i->ifa_addr)->sin_addr.s_addr);
                ok = true;
            }
        freeifaddrs(l);
    }
    ifreq r{};
    strncpy(r.ifr_name, n.c_str(), IFNAMSIZ - 1);
    mtu = ioctl(ctl, SIOCGIFMTU, &r) ? 1500 : r.ifr_mtu;
    return ok;
}

static vector<string> default_ifaces() {  // interfaces that have a default route
    vector<string> out;
    FILE* f = fopen("/proc/net/route", "r");
    if (!f) return out;
    char line[512], n[64];
    unsigned long dst, gw, fl, mask;
    int a, b, c;
    if (fgets(line, sizeof line, f))
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%63s %lx %lx %lx %d %d %d %lx", n, &dst, &gw, &fl, &a, &b, &c, &mask) == 8 && !dst && !mask && (fl & 1)) out.push_back(n);
    fclose(f);
    return out;
}

static bool skipped(const string& n) {  // loopback and virtual interfaces are not merged by default
    for (const char* p : {"lo", "docker", "veth", "br-", "virbr", "tun", "tap", "IAM", "wg", "tailscale", "zt"})
        if (!n.compare(0, strlen(p), p)) return true;
    return false;
}

static bool fw(const char* op, const string& dev) {  // replies come to ports the kernel doesn't know: drop them AFTER we've read them
    bool ok = true;
    for (const char* pr : {"tcp", "udp"})
        ok &= run({"iptables", "-w", op, "INPUT", "-i", dev, "-p", pr, "--dport", to_string(PLO) + ":" + to_string(PHI), "-j", "DROP"}) == 0;
    return ok;
}

static bool open_socks(Adapter& a) {  // raw socket pinned to the adapter (send), packet socket on it (receive replies)
    if (a.raw >= 0) close(a.raw);
    if (a.pkt >= 0) close(a.pkt);
    a.idx = if_nametoindex(a.name.c_str());
    a.raw = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (a.raw < 0 || setsockopt(a.raw, SOL_SOCKET, SO_BINDTODEVICE, a.name.c_str(), a.name.size() + 1)) return false;
    a.pkt = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_IP));
    sockaddr_ll s{};
    s.sll_family = AF_PACKET; s.sll_protocol = htons(ETH_P_IP); s.sll_ifindex = a.idx;
    if (a.pkt < 0 || bind(a.pkt, (sockaddr*)&s, sizeof s)) return false;
    int one = 1, big = 4 << 20;
#ifdef PACKET_IGNORE_OUTGOING
    setsockopt(a.pkt, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one);
#endif
    setsockopt(a.pkt, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
    setsockopt(a.raw, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof big);
    return true;
}

// ---- flows
static void drop_rev(Flow& f) { auto it = rev.find(rk(f.ad, f.proto, f.np)); if (it != rev.end() && it->second == &f) rev.erase(it); }

static bool attach(Flow& f, int ad) {  // give a flow an adapter and a free port on it (also used to move a flow)
    u16 np = 0;
    for (unsigned i = 0; i <= PHI - PLO && !np; i++) {
        cursor = cursor >= PHI ? PLO : cursor + 1;
        if (!rev.count(rk(ad, f.proto, cursor))) np = cursor;
    }
    if (!np) return false;
    if (f.np) drop_rev(f);
    f.ad = ad; f.np = np; rev[rk(ad, f.proto, np)] = &f;
    ads[ad].flows++; ads[ad].served++;
    return true;
}

static int pick(int skip) {  // least busy adapter (flows per weight); fewest served breaks ties = round-robin when idle
    int64_t t = now_ms();
    for (int pass = 0; pass < 2; pass++) {  // pass 0 avoids adapters that recently failed, pass 1 takes anything that is up
        int best = -1; double bs = 0, bv = 0;
        for (int i = 0; i < (int)ads.size(); i++) {
            Adapter& a = ads[i];
            if (!a.up || i == skip || (!pass && a.bad > t)) continue;
            double busy = (a.flows + 1) / a.weight, served = a.served / a.weight;
            if (best < 0 || busy < bs || (busy == bs && served < bv)) { best = i; bs = busy; bv = served; }
        }
        if (best >= 0) return best;
    }
    return -1;
}

static void purge(int ad) { for (auto it = flows.begin(); it != flows.end();) if (it->second.ad == ad) { drop_rev(it->second); it = flows.erase(it); } else ++it; }

static void sweep() {  // forget finished/idle flows and recount how busy each adapter is
    int64_t t = now_ms();
    for (auto& a : ads) a.flows = 0;
    for (auto it = flows.begin(); it != flows.end();) {
        Flow& f = it->second;
        int64_t idle = t - f.last;
        bool done = f.proto == 6 && (f.rst || (f.fin_out && f.fin_in));
        int64_t ttl = f.proto == 6 ? (done ? 15000 : f.replied ? 6 * 3600000LL : 30000) : f.proto == 17 ? 120000 : 30000;
        if (idle > ttl) { drop_rev(f); it = flows.erase(it); continue; }
        if (!done && (f.proto == 6 || idle < 5000)) ads[f.ad].flows++;
        ++it;
    }
}

static void refresh() {  // notice adapters that went down, came back, or changed address
    for (int i = 0; i < (int)ads.size(); i++) {
        Adapter& a = ads[i];
        u32 ip = a.ip; int mtu;
        bool up = ifinfo(a.name, ip, mtu);
        if (up == a.up && ip == a.ip && (int)if_nametoindex(a.name.c_str()) == a.idx) continue;
        if (up != a.up) say("%s is %s", a.name.c_str(), up ? "up again" : "down");
        if (a.up) purge(i);  // its connections cannot continue with another address
        if (up) { open_socks(a); a.fails = 0; a.bad = 0; }
        a.up = up; a.ip = ip;
    }
}

// ---- forwarding
static void emit(Adapter& a, Pkt& p) {
    sockaddr_in to{};
    to.sin_family = AF_INET; to.sin_addr.s_addr = htonl(r32(p.d + 16));
    if (sendto(a.raw, p.d, p.tot, 0, (sockaddr*)&to, sizeof to) > 0) a.bytes += p.tot;
}

static void put(const u8* d, size_t n) { ssize_t w = write(tunfd, d, n); (void)w; }

static void to_apps(Pkt& p) {  // write to IAM; an oversized TCP packet (GRO/offload) is cut into MTU-sized pieces
    if (p.tot <= (size_t)tun_mtu) { csum(p); put(p.d, p.tot); return; }
    size_t th = (p.t[12] >> 4) * 4, hdr = p.ihl + th;
    if (p.proto != 6 || th < 20 || hdr >= p.tot || (size_t)tun_mtu <= hdr) return;
    size_t mss = tun_mtu - hdr, len = p.tot - hdr;
    u32 seq = r32(p.t + 4); u16 id = r16(p.d + 4); u8 fl = p.t[13];
    vector<u8> s(tun_mtu);
    for (size_t off = 0; off < len; off += mss) {
        size_t n = min(mss, len - off);
        memcpy(s.data(), p.d, hdr); memcpy(&s[hdr], p.d + hdr + off, n);
        Pkt q{s.data(), s.data() + p.ihl, hdr + n, p.ihl, th + n, 6};
        w16(q.d + 2, q.tot); w16(q.d + 4, id++); w32(q.t + 4, seq + off);
        if (off + n < len) q.t[13] = fl & ~0x09;  // FIN and PSH only on the last piece
        csum(q); put(q.d, q.tot);
    }
}

static void from_tun(u8* d, size_t n) {  // a packet an app sent into IAM
    Pkt p;
    u32 src, dst;
    if (!parse(d, n, p) || (src = r32(d + 12)) == 0 || (dst = r32(d + 16)) >= 0xE0000000u) return;  // no multicast/broadcast
    for (auto& a : ads) if (a.up && a.ip == src) { emit(a, p); return; }  // already uses an adapter address: pass through
    u16 sp, dp = 0; u8 fl = 0;
    if (p.proto == 1) { if (p.t[0] != 8) return; sp = r16(p.t + 4); }  // ping request: the echo id acts as port
    else { sp = r16(p.t); dp = r16(p.t + 2); if (p.proto == 6) fl = p.t[13]; }

    int64_t now = now_ms();
    Key k = key(src, dst, sp, dp, p.proto);
    auto it = flows.find(k);
    if (it == flows.end()) {  // new flow: choose an adapter
        int ad = pick(-1);
        if (ad < 0) return;
        Flow nf{};
        nf.sip = src; nf.dip = dst; nf.sport = sp; nf.dport = dp; nf.proto = p.proto;
        it = flows.emplace(k, nf).first;
        if (!attach(it->second, ad)) { flows.erase(it); return; }
        if (verbose) say("%u %s:%u -> %s:%u via %s", p.proto, ipstr(src).c_str(), sp, ipstr(dst).c_str(), dp, ads[ad].name.c_str());
    }
    Flow& f = it->second;
    if ((fl & 0x12) == 0x02) {  // SYN again with no reply yet: that adapter probably has no way out, try another
        if (f.syn && !f.replied && now - f.syn > 700) {
            Adapter& o = ads[f.ad];
            if (++o.fails >= 3) { o.fails = 0; o.bad = now + 10000; say("%s is not answering, avoiding it for 10 s", o.name.c_str()); }
            int ad = pick(f.ad);
            if (ad >= 0 && attach(f, ad) && verbose) say("no answer, retrying via %s", ads[ad].name.c_str());
        }
        f.syn = now;
    }
    f.last = now;
    if (fl & 4) f.rst = true;
    if (fl & 1) f.fin_out = true;
    Adapter& a = ads[f.ad];
    w32(d + 12, a.ip);
    w16(p.t + (p.proto == 1 ? 4 : 0), f.np);
    csum(p);
    emit(a, p);
}

static void from_adapter(int ad, u8* d, size_t n) {  // a packet that arrived on an adapter; only replies to our flows are taken
    Pkt p;
    Adapter& a = ads[ad];
    if (!parse(d, n, p) || r32(d + 16) != a.ip) return;
    u16 port, rp = 0; u8 fl = 0;
    if (p.proto == 1) { if (p.t[0] != 0) return; port = r16(p.t + 4); }  // echo reply
    else { port = r16(p.t + 2); rp = r16(p.t); if (p.proto == 6) fl = p.t[13]; }
    auto it = rev.find(rk(ad, p.proto, port));
    if (port < PLO || it == rev.end()) return;
    Flow& f = *it->second;
    if (r32(d + 12) != f.dip || (p.proto != 1 && rp != f.dport)) return;
    f.last = now_ms(); f.replied = true; a.fails = 0; a.bytes += p.tot;
    if (fl & 4) f.rst = true;
    if (fl & 1) f.fin_in = true;
    w32(d + 16, f.sip);
    w16(p.t + (p.proto == 1 ? 4 : 2), f.sport);
    to_apps(p);
}

// ---- setup, stats, main
static bool open_tun(int mtu) {
    tunfd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    ifreq r{};
    r.ifr_flags = IFF_TUN | IFF_NO_PI;  // layer 3 (raw IP packets, no Ethernet header)
    strncpy(r.ifr_name, TUNNAME, IFNAMSIZ - 1);
    if (tunfd < 0 || ioctl(tunfd, TUNSETIFF, &r)) return false;
    // Two /1 routes beat any default route without replacing it; they vanish with the interface.
    return run({"ip", "addr", "add", "10.77.0.1/24", "dev", TUNNAME}, false) == 0 &&
           run({"ip", "link", "set", TUNNAME, "mtu", to_string(mtu), "up"}, false) == 0 &&
           run({"ip", "route", "add", "0.0.0.0/1", "dev", TUNNAME}, false) == 0 &&
           run({"ip", "route", "add", "128.0.0.0/1", "dev", TUNNAME}, false) == 0;
}

static void stats(double secs) {
    string s; double tot = 0;
    for (auto& a : ads) {
        double m = (a.bytes - a.mark) * 8 / 1e6 / secs;
        a.mark = a.bytes; tot += m;
        char b[96]; snprintf(b, sizeof b, "  %s: %.1f Mbit/s (%zu flows)%s", a.name.c_str(), m, a.flows, a.up ? "" : " [down]");
        s += b;
    }
    say("total %.1f Mbit/s |%s", tot, s.c_str());
}

static void cleanup() {
    if (tunfd >= 0) close(tunfd);  // deletes IAM and its routes
    for (auto& a : ads) fw("-D", a.name);
}

int main(int argc, char** argv) {
    vector<pair<string, double>> cand;
    bool list = false;
    for (int i = 1; i < argc; i++) {
        string a = argv[i];
        if (a == "-v") verbose = true;
        else if (a == "--list") list = true;
        else if ((a == "-i" || a == "--iface") && i + 1 < argc) {  // eth0,wlan0:2  (name[:weight], comma separated)
            string s = argv[++i] + string(",");
            for (size_t b = 0, c; (c = s.find(',', b)) != string::npos; b = c + 1) {
                string it = s.substr(b, c - b);
                size_t col = it.find(':');
                double w = col == string::npos ? 1 : atof(it.c_str() + col + 1);
                if (!it.empty()) cand.push_back({it.substr(0, col), w > 0 ? w : 1});
            }
        } else { puts("usage: sudo IAM [-i eth0,wlan0:2] [-v] [--list]"); return a == "-h" ? 0 : 2; }
    }
    ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (cand.empty()) for (auto& n : default_ifaces()) if (!skipped(n)) cand.push_back({n, 1});
    for (auto& c : cand) {
        Adapter a;
        a.name = c.first; a.weight = c.second;
        if (any_of(ads.begin(), ads.end(), [&](const Adapter& x) { return x.name == a.name; })) continue;
        if (!(a.up = ifinfo(a.name, a.ip, a.mtu))) { fprintf(stderr, "IAM: %s is not up, skipping it\n", a.name.c_str()); continue; }
        ads.push_back(a);
    }
    if (list) { for (auto& a : ads) printf("%s  %s  mtu %d  weight %g\n", a.name.c_str(), ipstr(a.ip).c_str(), a.mtu, a.weight); return ads.empty(); }
    if (geteuid()) { fputs("IAM: needs root (run it with sudo)\n", stderr); return 1; }
    if (ads.empty()) { fputs("IAM: no usable adapter found (see --list, or use -i)\n", stderr); return 1; }

    tun_mtu = 65535;
    for (auto& a : ads) tun_mtu = min(tun_mtu, a.mtu);
    struct sigaction sa{};
    sa.sa_handler = [](int) { quit = 1; };
    for (int s : {SIGINT, SIGTERM, SIGHUP}) sigaction(s, &sa, nullptr);
    for (auto& a : ads) {
        while (fw("-D", a.name)) {}  // leftovers of a crashed run
        if (!fw("-I", a.name) || !open_socks(a)) { fprintf(stderr, "IAM: cannot set up %s (iptables missing?): %s\n", a.name.c_str(), strerror(errno)); cleanup(); return 1; }
    }
    if (!open_tun(tun_mtu)) { fprintf(stderr, "IAM: cannot create %s (is the 'ip' command installed?): %s\n", TUNNAME, strerror(errno)); cleanup(); return 1; }
    say("%s is up (MTU %d); all new connections now use:", TUNNAME, tun_mtu);
    for (auto& a : ads) say("  %s (%s)", a.name.c_str(), ipstr(a.ip).c_str());

    vector<u8> buf(70000);
    int64_t t_sweep = now_ms(), t_ref = t_sweep, t_st = t_sweep;
    while (!quit) {
        vector<pollfd> pf{{tunfd, POLLIN, 0}};
        for (auto& a : ads) pf.push_back({a.pkt, POLLIN, 0});
        if (poll(pf.data(), pf.size(), 100) > 0)
            for (size_t k = 0; k < pf.size(); k++) {
                if (!(pf[k].revents & POLLIN)) continue;
                for (int burst = 0; burst < 256; burst++) {
                    ssize_t n;
                    if (k == 0) { n = read(tunfd, buf.data(), buf.size()); if (n > 0) from_tun(buf.data(), n); }
                    else {
                        sockaddr_ll sl{}; socklen_t len = sizeof sl;
                        n = recvfrom(pf[k].fd, buf.data(), buf.size(), 0, (sockaddr*)&sl, &len);
                        if (n > 0 && sl.sll_pkttype != PACKET_OUTGOING) from_adapter(k - 1, buf.data(), n);
                    }
                    if (n <= 0) break;
                }
            }
        int64_t t = now_ms();
        if (t - t_sweep >= 1000) { sweep(); t_sweep = t; }
        if (t - t_ref >= 2000) { refresh(); t_ref = t; }
        if (t - t_st >= 5000) { stats((t - t_st) / 1000.0); t_st = t; }
    }
    cleanup();
    say("stopped, network restored");
    return 0;
}