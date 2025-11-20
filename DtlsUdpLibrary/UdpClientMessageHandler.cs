using System.Text;
using DotNetty.Transport.Channels;
using DotNetty.Transport.Channels.Sockets;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// UDP客户端消息处理器
    /// </summary>
    internal class UdpClientMessageHandler : SimpleChannelInboundHandler<DatagramPacket>
    {
        private readonly DtlsUdpClient _client;

        public UdpClientMessageHandler(DtlsUdpClient client)
        {
            _client = client;
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        protected override void ChannelRead0(IChannelHandlerContext context, DatagramPacket packet)
        {
            try
            {
                // 读取消息内容
                var buffer = packet.Content;
                var bytes = new byte[buffer.ReadableBytes];
                buffer.ReadBytes(bytes);
                var message = Encoding.UTF8.GetString(bytes);

                // 调用客户端处理消息
                _client.HandleMessage(packet.Sender, message);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理UDP消息出错: {ex.Message}");
            }
        }

        /// <summary>
        /// 处理异常
        /// </summary>
        public override void ExceptionCaught(IChannelHandlerContext context, Exception exception)
        {
            Console.WriteLine($"UDP客户端处理器异常: {exception.Message}");
            context.CloseAsync();
        }
    }
}