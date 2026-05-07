#include "capture.h"
#include "packet_pool.h"
#include <iostream>
#include <atomic>
#include <thread>

void capture_thread_func(pcap_t* adhandle,
    ThreadSafeQueue<PacketPtr>& queue,
    std::atomic<bool>& running,
    PacketPool* pool)
{
    if (!adhandle) {
        std::cerr << "错误：pcap 句柄无效，无法开始抓包。\n";
        running.store(false);
        queue.notifyAll();
        return;
    }

#ifdef _WIN32
    // Windows + Npcap
    if (adhandle) {
        pcap_setmintocopy(adhandle, 1);
        #ifdef MODE_CAPT
        pcap_setmode(adhandle, MODE_CAPT);
        #endif
    }
#endif

    while (running.load()) {

        struct pcap_pkthdr* header = nullptr;
        const u_char* pkt_data = nullptr;
        int res = pcap_next_ex(adhandle, &header, &pkt_data);

        if (res == 1 && header && pkt_data) {
            PacketPtr pkt = pool ? pool->acquire()
                                 : std::make_shared<Packet>();

            pkt->ts = header->ts;
            pkt->len = header->len;
            pkt->data.assign(pkt_data, pkt_data + header->caplen);

            queue.push(pkt);  // push to parse thread
        }
        else if (res == 0) {
            // timeout (no packet)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }
        else if (res == -1) {
            // error 　 break
            std::cerr << "pcap_next_ex error: " << pcap_geterr(adhandle) << "\n";
            break;
        }
        else if (res == -2) {
            // EOF or pcap_breakloop
            break;
        }
    }

    running.store(false);
    queue.notifyAll();
}

