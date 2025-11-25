using System.Net;
using DotNetty.Buffers;
using DotNetty.Transport.Channels;
using DotNetty.Transport.Channels.Sockets;
using DotNetty.Common.Utilities;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// UDP服务器处理器，用于处理UDP消息的接收
    /// </summary>
    internal class UdpServerHandler : ChannelHandlerAdapter
    {
        private readonly DotNettyUdpTransportImpl _udpTransport;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="udpTransport">UDP传输实现</param>
        public UdpServerHandler(DotNettyUdpTransportImpl udpTransport)
        {
            _udpTransport = udpTransport;
        }

        /// <summary>
        /// 当通道读取到数据时调用
        /// </summary>
        /// <param name="context">通道处理上下文</param>
        /// <param name="message">接收到的消息</param>
        public override void ChannelRead(IChannelHandlerContext context, object message)
        {
            if (message is DatagramPacket packet)
            {
                IByteBuffer content = packet.Content;
                byte[] data = new byte[content.ReadableBytes];
                content.ReadBytes(data);
                
                IPEndPoint sender = (IPEndPoint)packet.Sender;
                
                // 将接收到的数据传递给UDP传输实现处理
                _udpTransport.HandleReceivedMessage(sender, data);
            }
            
            // 释放消息对象
            ReferenceCountUtil.Release(message);
        }

        /// <summary>
        /// 当通道读取完成时调用
        /// </summary>
        /// <param name="context">通道处理上下文</param>
        public override void ChannelReadComplete(IChannelHandlerContext context)
        {
            context.Flush();
        }

        /// <summary>
        /// 当发生异常时调用
        /// </summary>
        /// <param name="context">通道处理上下文</param>
        /// <param name="exception">发生的异常</param>
        public override void ExceptionCaught(IChannelHandlerContext context, System.Exception exception)
        {
            // 记录异常但不关闭通道（UDP是无连接的）
            System.Console.WriteLine($"UDP处理器异常: {exception.Message}");
        }
    }
}