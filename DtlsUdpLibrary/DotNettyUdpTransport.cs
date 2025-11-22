using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using DotNetty.Buffers;
using DotNetty.Transport.Bootstrapping;
using DotNetty.Transport.Channels;
using DotNetty.Transport.Channels.Sockets;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 基于DotNetty的通用UDP通信类，不区分服务端和客户端
    /// </summary>
    public class DotNettyUdpTransport : IDisposable
    {
        private readonly MultithreadEventLoopGroup _group;
        private readonly Bootstrap _bootstrap;
        private IChannel? _channel;
        private readonly int _localPort;
        private bool _isDisposed = false;
        
        /// <summary>
        /// 接收到消息时触发的事件
        /// </summary>
        public event EventHandler<UdpMessageReceivedEventArgs>? MessageReceived;
        
        /// <summary>
        /// 通信状态变更时触发的事件
        /// </summary>
        public event EventHandler<bool>? ConnectionStatusChanged;
        
        /// <summary>
        /// 是否已连接
        /// </summary>
        public bool IsConnected => _channel?.Active ?? false;
        
        /// <summary>
        /// 本地端点
        /// </summary>
        public EndPoint? LocalEndPoint => _channel?.LocalAddress;
        
        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="localPort">本地端口，0表示随机分配</param>
        public DotNettyUdpTransport(int localPort = 0)
        {
            _localPort = localPort;
            _isDisposed = false;
            _group = new MultithreadEventLoopGroup();
            _bootstrap = new Bootstrap();
            _bootstrap
                .Group(_group)
                .Channel<SocketDatagramChannel>()
                .Option(ChannelOption.SoBroadcast, true)
                .Handler(new ActionChannelInitializer<ISocketChannel>(channel =>
                {
                    var pipeline = channel.Pipeline;
                    pipeline.AddLast(new UdpServerHandler(this));
                }));
        }
        
        /// <summary>
        /// 启动通信
        /// </summary>
        public async Task StartAsync()
        {
            if (_isDisposed) throw new ObjectDisposedException(nameof(DotNettyUdpTransport));
            if (_channel != null && _channel.Active) return;
            
            _channel = await _bootstrap.BindAsync(_localPort);
            OnConnectionStatusChanged(true);
        }
        
        /// <summary>
        /// 停止通信
        /// </summary>
        public async Task StopAsync()
        {
            if (_channel != null)
            {
                await _channel.CloseAsync();
                _channel = null;
                OnConnectionStatusChanged(false);
            }
        }
        
        /// <summary>
        /// 发送消息到指定端点
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="data">要发送的数据</param>
        public async Task SendAsync(EndPoint remoteEndPoint, byte[] data)
        {
            if (_isDisposed) throw new ObjectDisposedException(nameof(DotNettyUdpTransport));
            if (_channel == null || !_channel.Active) throw new InvalidOperationException("Transport not started");
            
            var buffer = Unpooled.WrappedBuffer(data);
            await _channel.WriteAndFlushAsync(new DatagramPacket(buffer, remoteEndPoint));
        }
        
        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        internal void HandleMessageReceived(EndPoint sender, byte[] data)
        {
            MessageReceived?.Invoke(this, new UdpMessageReceivedEventArgs(sender, data));
        }
        
        /// <summary>
        /// 触发连接状态变更事件
        /// </summary>
        private void OnConnectionStatusChanged(bool isConnected)
        {
            ConnectionStatusChanged?.Invoke(this, isConnected);
        }
        
        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            if (!_isDisposed)
            {
                _channel?.CloseAsync().Wait();
                _group.ShutdownGracefullyAsync().Wait();
            }
        }
    }
    
    /// <summary>
    /// UDP消息接收事件参数
    /// </summary>
    public class UdpMessageReceivedEventArgs : EventArgs
    {
        /// <summary>
        /// 发送方端点
        /// </summary>
        public EndPoint Sender { get; }
        
        /// <summary>
        /// 接收的数据
        /// </summary>
        public byte[] Data { get; }
        
        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="sender">发送方端点</param>
        /// <param name="data">接收的数据</param>
        public UdpMessageReceivedEventArgs(EndPoint sender, byte[] data)
        {
            Sender = sender;
            Data = data;
        }
    }
    
    /// <summary>
    /// UDP处理器
    /// </summary>
    internal class UdpServerHandler : SimpleChannelInboundHandler<DatagramPacket>
    {
        private readonly DotNettyUdpTransport _transport;
        
        public UdpServerHandler(DotNettyUdpTransport transport)
        {
            _transport = transport;
        }
        
        protected override void ChannelRead0(IChannelHandlerContext ctx, DatagramPacket packet)
        {
            // 获取数据并触发事件
            var buffer = packet.Content;
            var data = new byte[buffer.ReadableBytes];
            buffer.ReadBytes(data);
            
            _transport.HandleMessageReceived(packet.Sender, data);
        }
        
        public override void ExceptionCaught(IChannelHandlerContext ctx, Exception exception)
        {
            // 记录异常但不关闭连接
            Console.WriteLine($"Exception in UDP handler: {exception.Message}");
        }
    }
}