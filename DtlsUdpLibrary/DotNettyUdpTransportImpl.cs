using System;
using System.Net;
using System.Threading.Tasks;
using DotNetty.Buffers;
using DotNetty.Transport.Bootstrapping;
using DotNetty.Transport.Channels;
using DotNetty.Transport.Channels.Sockets;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DotNetty UDP传输实现
    /// </summary>
    internal class DotNettyUdpTransportImpl : IUdpTransport, IDisposable
    {
        private readonly IEventLoopGroup _eventLoopGroup;
        private readonly Bootstrap _bootstrap;
        private IChannel _channel;
        private bool _isRunning = false;
        private readonly object _lock = new object();

        /// <summary>
        /// 消息接收事件
        /// </summary>
        public event EventHandler<UdpMessageReceivedEventArgs> MessageReceived;

        /// <summary>
        /// 获取是否正在运行
        /// </summary>
        public bool IsRunning => _isRunning;

        /// <summary>
        /// 获取本地端点
        /// </summary>
        public IPEndPoint LocalEndPoint => (IPEndPoint)_channel?.LocalAddress;

        /// <summary>
        /// 构造函数
        /// </summary>
        public DotNettyUdpTransportImpl()
        {
            _eventLoopGroup = new MultithreadEventLoopGroup(1);
            _bootstrap = new Bootstrap();
            _channel = null;
            _isRunning = false;
            _lock = new object();
            // 初始化事件以避免在退出构造函数时为null
            MessageReceived = delegate { };
            _bootstrap
                .Group(_eventLoopGroup)
                .Channel<SocketDatagramChannel>()
                .Handler(new ActionChannelInitializer<IChannel>(channel =>
                {
                    var pipeline = channel.Pipeline;
                    pipeline.AddLast(new UdpServerHandler(this));
                }));
        }

        /// <summary>
        /// 启动UDP传输
        /// </summary>
        /// <param name="port">端口号</param>
        public async Task StartAsync(int port)
        {
            lock (_lock)
            {
                if (_isRunning)
                {
                    throw new InvalidOperationException("传输已经在运行中");
                }
            }

            try
            {
                _channel = await _bootstrap.BindAsync(port);
                _isRunning = true;
            }
            catch (Exception ex)
            {
                throw new Exception($"无法绑定到端口 {port}", ex);
            }
        }

        /// <summary>
        /// 停止UDP传输
        /// </summary>
        public async Task StopAsync()
        {
            lock (_lock)
            {
                if (!_isRunning)
                {
                    return;
                }
                _isRunning = false;
            }

            try
            {
                if (_channel != null)
                {
                    await _channel.CloseAsync();
                    _channel = null;
                }
            }
            finally
            {
                await _eventLoopGroup.ShutdownGracefullyAsync();
            }
        }

        /// <summary>
        /// 发送数据
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="data">数据</param>
        public async Task SendAsync(IPEndPoint remoteEndPoint, byte[] data)
        {
            if (!_isRunning)
            {
                throw new InvalidOperationException("传输未运行");
            }

            if (remoteEndPoint == null)
            {
                throw new ArgumentNullException(nameof(remoteEndPoint));
            }

            if (data == null)
            {
                throw new ArgumentNullException(nameof(data));
            }

            if (_channel == null || !_channel.Active)
            {
                throw new InvalidOperationException("通道未激活");
            }

            var buffer = Unpooled.Buffer(data.Length);
            buffer.WriteBytes(data);
            
            await _channel.WriteAndFlushAsync(new DatagramPacket(buffer, remoteEndPoint));
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        /// <param name="sender">发送方端点</param>
        /// <param name="data">接收到的数据</param>
        internal void HandleReceivedMessage(IPEndPoint sender, byte[] data)
        {
            MessageReceived?.Invoke(this, new UdpMessageReceivedEventArgs(sender, data));
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            _ = StopAsync();
        }
    }
}