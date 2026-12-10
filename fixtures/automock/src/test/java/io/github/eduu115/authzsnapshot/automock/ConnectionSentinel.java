package io.github.eduu115.authzsnapshot.automock;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A local server that accepts and counts connections. The datasource, Kafka and Redis addresses of a test are pointed at
 * it: if anything in the context tries to reach infrastructure, the counter goes up.
 */
final class ConnectionSentinel {

    private static final AtomicInteger ACCEPTED = new AtomicInteger();
    private static final ServerSocket SERVER = open();

    private ConnectionSentinel() {}

    private static ServerSocket open() {
        try {
            ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(() -> {
                while (!server.isClosed()) {
                    try (Socket ignored = server.accept()) {
                        ACCEPTED.incrementAndGet();
                    } catch (IOException e) {
                        return;
                    }
                }
            }, "connection-sentinel");
            acceptor.setDaemon(true);
            acceptor.start();
            return server;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static int port() {
        return SERVER.getLocalPort();
    }

    static int accepted() {
        return ACCEPTED.get();
    }
}
