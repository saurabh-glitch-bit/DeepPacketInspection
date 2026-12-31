# Multithreaded Deep Packet Inspection (DPI) Engine

A high-performance **C++17** network inspection engine that captures live traffic using `libpcap`, parses layered binary protocols (Ethernet → IPv4 → TCP/UDP), and scans application-layer payloads in parallel using a **producer–consumer thread pool**.

Includes a built-in **benchmark tool** to measure single-threaded vs. multithreaded throughput and verify thread-safe packet integrity.

---

## Tech Stack
* **Language:** C++17
* **Networking:** `libpcap` (live packet capture & offline `.pcap` replay)
* **Concurrency:** POSIX Threads (`std::thread`, `std::mutex`, `std::condition_variable`)
* **Build & Deployment:** `Makefile`, `CMake`, `Docker`

---

## Architecture

To prevent kernel buffer drops under heavy traffic, packet capture and payload inspection are decoupled across threads:

```text
Network Interface
       │
       ▼
[ Capture Thread ]  (Producer: copies raw bytes, never blocks)
       │
       ▼
[  PacketQueue   ]  (Thread-safe queue: mutex + condition_variable)
       │
   ┌───┴───┬───────┐
   ▼       ▼       ▼
[Wkr 1] [Wkr 2] [Wkr N]  (Consumers: parallel header parsing & signature scanning)