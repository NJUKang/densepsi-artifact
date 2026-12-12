#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <iostream>
#include <sstream>
#include <string>

int create_server_socket(const char *ipaddr, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        exit(1);
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ipaddr, &addr.sin_addr) != 1) {
        perror("inet_pton");
        close(fd);
        exit(1);
    }

    if (bind(fd, (sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        exit(1);
    }

    if (listen(fd, 5) < 0) {
        perror("listen");
        close(fd);
        exit(1);
    }

    return fd;
}

int create_client_socket(const char *ipaddr, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        exit(1);
    }

    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ipaddr, &addr.sin_addr) != 1) {
        perror("inet_pton");
        close(fd);
        exit(1);
    }

    // Poll every 50 ms: a long back-off would leave the server idle in its
    // timed offline phase until the client's next attempt.
    for (unsigned attempt = 0;
         connect(fd, (sockaddr *)&addr, sizeof(addr)) < 0; ++attempt) {
        if (attempt % 100 == 0)
            std::cerr << "connection failed, retrying..." << std::endl;
        usleep(50000);
    }

    return fd;
}

// 阻塞式完整发送
ssize_t send_all(int sock, const void *buf, size_t len) {
    size_t total = 0;
    const char *p = (const char *)buf;

    while (total < len) {
        ssize_t n = send(sock, p + total, len - total, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return total;
        total += n;
    }
    return total;
}

bool send_stream(int sock, std::stringstream &ss) {
    std::string data = ss.str();
    uint32_t size = data.size();

    uint32_t net_size = htonl(size); // 网络字节序

    // 1. 发送 4 byte size
    if (send_all(sock, &net_size, sizeof(net_size)) != sizeof(net_size))
        return false;

    // 2. 发送实际数据
    if (send_all(sock, data.data(), size) != (ssize_t)size)
        return false;

    return true;
}

// 阻塞式完整接收
ssize_t recv_all(int sock, void *buf, size_t len) {
    size_t total = 0;
    char *p = (char *)buf;

    while (total < len) {
        ssize_t n = recv(sock, p + total, len - total, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return total; // 对端关闭
        total += n;
    }
    return total;
}

bool recv_stream(int sock, std::stringstream &ss) {
    ss.str(""); // 清空
    ss.clear();

    uint32_t net_size;

    // 1. 接收 4 byte size
    if (recv_all(sock, &net_size, sizeof(net_size)) != sizeof(net_size))
        return false;

    uint32_t size = ntohl(net_size);
    if (size == 0)
        return true;

    // 2. 为数据分配 buffer
    std::string data(size, '\0');

    // 3. 按长度完整接收
    if (recv_all(sock, data.data(), size) != (ssize_t)size)
        return false;

    // 4. 放入 stringstream
    ss.write(data.data(), data.size());

    return true;
}