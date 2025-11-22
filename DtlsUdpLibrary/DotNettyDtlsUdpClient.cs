using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 基于DotNetty的DTLS UDP客户端类
    /// </summary>
    public class DotNettyDtlsUdpClient : IDisposable
    {
        private readonly int _localPort;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private readonly DotNettyUdpTransport _udpTransport;
        private IPEndPoint? _remoteEndPoint;
        private DtlsHandler? _dtlsHandler;
        private bool _isConnected;
        private bool _isDisposed;
        private string _sessionId;

        // 事件定义
        public event EventHandler<MessageReceivedEventArgs>? MessageReceived;
        public event EventHandler<EventArgs>? Connected;
        public event EventHandler<EventArgs>? Disconnected;

        /// <summary>
        /// 会话ID
        /// </summary>
        public string SessionId => _sessionId;

        /// <summary>
        /// 是否已连接
        /// </summary>
        public bool IsConnected => _isConnected;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="localPort">本地端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（客户端模式可选）</param>
        public DotNettyDtlsUdpClient(int localPort = 0, bool enableDtls = false, X509Certificate2? certificate = null)
        {
            _localPort = localPort;
            _enableDtls = enableDtls;
            _certificate = certificate;
            _isConnected = false;
            _isDisposed = false;
            _sessionId = Guid.NewGuid().ToString();
            _udpTransport = new DotNettyUdpTransport(localPort);
            _udpTransport.MessageReceived += OnMessageReceived;
            
            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls && _certificate == null)
            {
                _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate($"DtlsUdpClient_{_localPort}");
            }
        }

        /// <summary>
        /// 连接到服务器
        /// </summary>
        /// <param name="serverAddress">服务器地址</param>
        /// <param name="serverPort">服务器端口</param>
        public async Task ConnectAsync(string serverAddress, int serverPort)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (_isConnected)
                return;

            try
            {
                // 解析服务器地址
                IPAddress[] addresses = Dns.GetHostAddresses(serverAddress);
                if (addresses.Length == 0)
                    throw new ArgumentException($"无法解析地址: {serverAddress}");

                _remoteEndPoint = new IPEndPoint(addresses[0], serverPort);
                
                // 启动UDP传输
                await _udpTransport.StartAsync();
                
                // 如果启用了DTLS，初始化DTLS处理器
                if (_enableDtls && _certificate != null)
                {
                    _dtlsHandler = new DtlsHandler(_certificate, false); // false表示客户端模式
                    // 发送握手请求
                    await SendHandshakeRequestAsync();
                }
                
                _isConnected = true;
                Console.WriteLine($"基于DotNetty的UDP客户端已连接到 {serverAddress}:{serverPort}，加密模式: {(_enableDtls ? "DTLS加密" : "未加密")}");
                
                // 触发连接事件
                Connected?.Invoke(this, EventArgs.Empty);
            }
            catch (Exception ex)
            {
                throw new Exception($"连接失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 断开连接
        /// </summary>
        public async Task DisconnectAsync()
        {
            if (!_isConnected || _isDisposed)
                return;

            try
            {
                await _udpTransport.StopAsync();
                _isConnected = false;
                
                // 重置DTLS处理器
                _dtlsHandler?.Reset();
                
                Console.WriteLine("UDP客户端已断开连接");
                
                // 触发断开连接事件
                Disconnected?.Invoke(this, EventArgs.Empty);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"断开连接时发生错误: {ex.Message}");
            }
        }

        /// <summary>
        /// 发送消息
        /// </summary>
        /// <param name="message">要发送的消息</param>
        public async Task SendAsync(string message)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (!_isConnected)
                throw new InvalidOperationException("客户端未连接");

            byte[] data = Encoding.UTF8.GetBytes(message);
            await SendAsync(data);
        }

        /// <summary>
        /// 发送数据
        /// </summary>
        /// <param name="data">要发送的数据</param>
        public async Task SendAsync(byte[] data)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpClient));

            if (!_isConnected)
                throw new InvalidOperationException("客户端未连接");

            try
            {
                byte[] sendData = data;
                
                // 如果启用了DTLS，加密数据
                if (_enableDtls && _dtlsHandler != null)
                {
                    try
                    {
                        sendData = _dtlsHandler.Encrypt(data);
                    }
                    catch (InvalidOperationException)
                    {
                        // 如果握手未完成，先发送握手请求
                        await SendHandshakeRequestAsync();
                        return; // 等待握手完成后再发送实际数据
                    }
                }
                
                // 使用DotNettyUdpTransport发送数据
                await _udpTransport.SendAsync(_remoteEndPoint, sendData);
            }
            catch (Exception ex)
            {
                throw new Exception($"发送数据失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送握手请求
        /// </summary>
        private async Task SendHandshakeRequestAsync()
        {
            byte[] handshakeRequest = Encoding.UTF8.GetBytes("HELLO_DTLS");
            await _udpTransport.SendAsync(_remoteEndPoint, handshakeRequest);
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        private void OnMessageReceived(object? sender, UdpMessageReceivedEventArgs e)
        {
            if (_isDisposed || !_isConnected)
                return;

            try
            {
                byte[] data = e.Data;
                
                // 如果启用了DTLS，处理加密数据
                if (_enableDtls && _dtlsHandler != null)
                {
                    byte[]? processedData = _dtlsHandler.ProcessData(data);
                    if (processedData != null && processedData.Length > 0)
                    {
                        // 检查是否是握手完成的消息
                        string message = Encoding.UTF8.GetString(processedData);
                        if (message == "DTLS_ESTABLISHED")
                        {
                            Console.WriteLine("DTLS握手完成，通信已加密");
                        }
                        else if (!message.StartsWith("DTLS_ESTABLISHED:"))
                        {   // 不处理握手响应消息，只处理实际数据
                            MessageReceived?.Invoke(this, new MessageReceivedEventArgs(message, _sessionId));
                        }
                    }
                }
                else
                {
                    // 直接处理未加密数据
                    string message = Encoding.UTF8.GetString(data);
                    MessageReceived?.Invoke(this, new MessageReceivedEventArgs(message, _sessionId));
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理接收到的消息时发生错误: {ex.Message}");
            }
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public async void Dispose()
        {
            if (!_isDisposed)
            {
                _isDisposed = true;
                await DisconnectAsync();
                _udpTransport.Dispose();
            }
        }
    }
}