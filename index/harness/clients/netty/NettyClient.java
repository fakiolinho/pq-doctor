import io.netty.bootstrap.Bootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import java.io.File;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class NettyClient {
    public static void main(String[] args) throws Exception {
        String url = args.length > 0 ? args[0] : "https://subject:8443/cdn-cgi/trace";
        URI uri = new URI(url);
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : 443;
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        String caPath = System.getenv("PQ_INDEX_CA");
        if (caPath == null) caPath = "/harness/tls/tls.crt";
        SslContext sslCtx = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new File(caPath))
                .build();
        EventLoopGroup group = new NioEventLoopGroup(1);
        final StringBuilder response = new StringBuilder();
        final CountDownLatch latch = new CountDownLatch(1);
        final boolean[] ok = {false};
        try {
            Bootstrap b = new Bootstrap();
            b.group(group).channel(NioSocketChannel.class).handler(new ChannelInitializer<SocketChannel>() {
                @Override protected void initChannel(SocketChannel ch) {
                    ch.pipeline().addLast(sslCtx.newHandler(ch.alloc(), host, port));
                    ch.pipeline().addLast(new SimpleChannelInboundHandler<ByteBuf>() {
                        @Override public void channelRead0(ChannelHandlerContext ctx, ByteBuf msg) {
                            response.append(msg.toString(StandardCharsets.UTF_8));
                        }
                        @Override public void channelInactive(ChannelHandlerContext ctx) {
                            ok[0] = response.indexOf("kex=") >= 0;
                            latch.countDown();
                        }
                        @Override public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                            cause.printStackTrace();
                            ctx.close();
                            latch.countDown();
                        }
                    });
                }
            });
            Channel ch = b.connect(host, port).sync().channel();
            ch.writeAndFlush(Unpooled.copiedBuffer(
                    "GET " + path + " HTTP/1.0\r\nHost: " + host + "\r\n\r\n", StandardCharsets.UTF_8));
            latch.await(20, TimeUnit.SECONDS);
            ch.close();
            System.out.print(response);
            if (!ok[0]) System.exit(1);
        } finally {
            group.shutdownGracefully().sync();
        }
    }
}
