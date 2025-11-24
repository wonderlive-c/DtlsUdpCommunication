using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using DtlsUdpLibrary;
using Microsoft.Extensions.Logging;

namespace DtlsUdpBlazorApp.Services
{

    /// <summary>
    /// P2P UDP会话 - 管理单个对等节点的通信
    /// </summary>
    public class P2PUdpSession : IDisposable
    {
        private readonly ILogger<P2PUdpSession> _logger;
        private readonly int _localPort;
        private readonly IPEndPoint _remoteEndPoint;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private Socket? _sharedSocket; // 共享的Socket
        
        private DtlsHandler? _dtlsHandler;
        private bool _isDisposed = false;
        private bool _isConnected = false;
        private byte[] _receiveBuffer = new byte[8192];

        // 事件
        public event EventHandler<P2PMessageReceivedEventArgs>? MessageReceived;
        public event EventHandler<P2PSessionDisconnectedEventArgs>? SessionDisconnected;

        public string SessionId { get; private set; }

        public P2PUdpSession(int localPort, IPEndPoint remoteEndPoint, bool enableDtls, X509Certificate2? certificate, Socket? sharedSocket = null, ILogger<P2PUdpSession>? logger = null)
        {
            _localPort = localPort;
            _remoteEndPoint = remoteEndPoint;
            _enableDtls = enableDtls;
            _certificate = certificate;
            _sharedSocket = sharedSocket;
            SessionId = GenerateSessionId();
            
            // 使用传入的日志器或创建默认日志器
            if (logger != null)
            {
                _logger = logger;
            }
            else
            {
                using var loggerFactory = LoggerFactory.Create(builder => builder.AddConsole());
                _logger = loggerFactory.CreateLogger<P2PUdpSession>();
            }
            
            Initialize();
        }

        /// <summary>
        /// 初始化会话
        /// </summary>
        private void Initialize()
        {
            try
            {
                // 如果提供了共享Socket，使用共享Socket；否则创建新的Socket
                if (_sharedSocket == null)
                {
                    // 创建UDP Socket
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                    socket.Bind(new IPEndPoint(IPAddress.Any, _localPort));
                    _sharedSocket = socket;
                }

                // 初始化DTLS处理器（如果启用）
                if (_enableDtls)
                {
                    // 在P2P场景中，基于端口号决定服务器/客户端角色
                    // 端口较小的作为服务器，端口较大的作为客户端
                    var remotePort = int.Parse(_remoteEndPoint.ToString().Split(':').Last());
                    bool isServer = _localPort < remotePort;
                    
                    _dtlsHandler = new DtlsHandler(_certificate, isServer);
                    _logger.LogDebug($"P2P会话 {SessionId} 初始化DTLS处理器，角色: {(isServer ? "服务器" : "客户端")}");
                }

                // 开始接收数据
                StartReceiving();
                
                _isConnected = true;
                _logger.LogInformation($"P2P会话初始化成功: {SessionId}");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"P2P会话初始化失败: {SessionId}");
                throw;
            }
        }

        /// <summary>
        /// 发送消息
        /// </summary>
        public async Task SendMessageAsync(string message)
        {
            if (!_isConnected || _isDisposed)
                throw new InvalidOperationException("会话未连接或已释放");

            try
            {
                byte[] data = Encoding.UTF8.GetBytes(message);
                
                // 如果启用了DTLS，加密数据
                if (_enableDtls && _dtlsHandler != null)
                {
                    if (!_dtlsHandler.IsHandshakeComplete)
                    {
                        await PerformDtlsHandshakeAsync();
                    }
                    
                    data = _dtlsHandler.Encrypt(data);
                }

                // 发送数据
                int bytesSent = _sharedSocket!.SendTo(data, _remoteEndPoint);
                _logger.LogDebug($"发送消息到 {_remoteEndPoint}: {message} (字节数: {bytesSent})");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"发送消息失败: {SessionId}");
                throw;
            }
        }

        /// <summary>
        /// 开始接收数据
        /// </summary>
        private void StartReceiving()
        {
            if (_sharedSocket == null) return;

            try
            {
                EndPoint remoteEndPoint = new IPEndPoint(IPAddress.Any, 0);
                _sharedSocket.BeginReceiveFrom(_receiveBuffer, 0, _receiveBuffer.Length, SocketFlags.None, 
                    ref remoteEndPoint, ReceiveCallback, remoteEndPoint);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"开始接收数据失败: {SessionId}");
            }
        }

        /// <summary>
        /// 接收数据回调
        /// </summary>
        private void ReceiveCallback(IAsyncResult ar)
        {
            if (!_isConnected || _isDisposed) return;

            try
            {
                EndPoint remoteEndPoint = new IPEndPoint(IPAddress.Any, 0);
                int bytesReceived = _sharedSocket!.EndReceiveFrom(ar, ref remoteEndPoint);

                // 检查是否来自预期的远程端点
                if (remoteEndPoint.ToString() == _remoteEndPoint.ToString())
                {
                    ProcessReceivedData(_receiveBuffer, bytesReceived, remoteEndPoint);
                }

                // 继续接收
                StartReceiving();
            }
            catch (ObjectDisposedException)
            {
                // Socket已释放，正常退出
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"接收数据回调失败: {SessionId}");
                
                // 尝试继续接收
                if (_isConnected && !_isDisposed)
                {
                    StartReceiving();
                }
            }
        }

        /// <summary>
        /// 处理接收到的数据
        /// </summary>
        private async void ProcessReceivedData(byte[] bufferData, int bytesReceived, EndPoint remoteEndPoint)
        {
            if (bytesReceived == 0) return;

            try
            {
                byte[] receivedData = new byte[bytesReceived];
                Array.Copy(bufferData, receivedData, bytesReceived);

                string message;
                
                _logger.LogDebug($"处理接收数据: {SessionId}, 数据长度: {bytesReceived}, 来源: {remoteEndPoint}");
                
                // 如果启用了DTLS，解密数据
                if (_enableDtls && _dtlsHandler != null)
                {
                    if (!_dtlsHandler.IsHandshakeComplete)
                    {
                        _logger.LogDebug($"DTLS握手未完成，处理握手数据: {SessionId}");
                        
                        // 处理DTLS握手
                        var processedData = _dtlsHandler.ProcessData(receivedData);
                        
                        // 检查是否需要发送握手响应
                        if (processedData != null && processedData.Length > 0)
                        {
                            string processedMessage = Encoding.UTF8.GetString(processedData);
                            _logger.LogDebug($"DTLS握手处理结果: {SessionId}, 响应消息: {processedMessage}");
                            
                            // 如果是握手响应，需要发送回去
                            if (processedMessage.StartsWith("DTLS_ESTABLISHED:"))
                            {
                                // 发送握手响应
                                await Task.Run(() => _sharedSocket!.SendTo(processedData, _remoteEndPoint));
                                _logger.LogDebug($"发送DTLS握手响应: {SessionId}, 目标地址: {_remoteEndPoint}");
                                
                                // 握手响应已发送，等待握手完成
                                return;
                            }
                            // 如果是握手确认消息，握手已完成
                            else if (processedMessage == "DTLS_ESTABLISHED")
                            {
                                _logger.LogDebug($"收到DTLS握手确认消息，握手完成: {SessionId}");
                                // 握手确认消息，不需要发送响应，握手已完成
                                return;
                            }
                            
                            if (processedMessage != "DTLS_ESTABLISHED")
                            {
                                message = processedMessage;
                            }
                            else
                            {
                                // DTLS_ESTABLISHED是握手确认消息，不处理为普通消息
                                return;
                            }
                        }
                        else
                        {
                            _logger.LogDebug($"DTLS握手进行中，无响应数据: {SessionId}");
                            // 握手进行中，不处理为消息
                            return;
                        }
                    }
                    else
                    {
                        // 解密数据
                        var decryptedData = _dtlsHandler.Decrypt(receivedData);
                        if (decryptedData != null && decryptedData.Length > 0)
                        {
                            message = Encoding.UTF8.GetString(decryptedData);
                            _logger.LogDebug($"DTLS握手已完成，解密数据: {SessionId}, 消息: {message}");
                        }
                        else
                        {
                            _logger.LogWarning($"DTLS解密返回空数据，可能不是加密数据: {SessionId}");
                            // 如果解密失败，尝试直接处理原始数据
                            message = Encoding.UTF8.GetString(receivedData, 0, bytesReceived);
                            _logger.LogDebug($"直接处理原始数据: {SessionId}, 消息: {message}");
                        }
                    }
                }
                else
                {
                    // 直接处理明文数据
                    message = Encoding.UTF8.GetString(receivedData, 0, bytesReceived);
                    _logger.LogDebug($"DTLS未启用，处理明文数据: {SessionId}, 消息: {message}");
                }

                // 触发消息接收事件
                MessageReceived?.Invoke(this, new P2PMessageReceivedEventArgs(SessionId, message, remoteEndPoint.ToString()));
                
                _logger.LogDebug($"收到来自 {remoteEndPoint} 的消息: {message}");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"处理接收数据失败: {SessionId}");
            }
        }

        /// <summary>
        /// 执行DTLS握手
        /// </summary>
        private async Task PerformDtlsHandshakeAsync()
        {
            if (_dtlsHandler == null) return;

            try
            {
                _logger.LogDebug($"开始DTLS握手: {SessionId}");
                
                // 在P2P场景中，基于端口号决定角色：端口较小的作为服务器，端口较大的作为客户端
                var remotePort = int.Parse(_remoteEndPoint.ToString().Split(':').Last());
                bool isServer = _localPort < remotePort;
                
                if (isServer)
                {
                    _logger.LogDebug($"作为DTLS服务器等待客户端握手请求: {SessionId}");
                    // 服务器模式：等待客户端发送握手请求
                    
                    // 等待握手请求（最多等待15秒）
                    var handshakeTimeout = TimeSpan.FromSeconds(15);
                    var startTime = DateTime.Now;
                    
                    while (!_dtlsHandler.IsHandshakeComplete)
                    {
                        if (DateTime.Now - startTime > handshakeTimeout)
                        {
                            _logger.LogError($"DTLS握手超时: {SessionId}, 握手状态: {_dtlsHandler.IsHandshakeComplete}");
                            throw new TimeoutException($"DTLS握手超时: {SessionId}");
                        }
                        
                        await Task.Delay(500); // 等待500毫秒再检查
                    }
                }
                else
                {
                    _logger.LogDebug($"作为DTLS客户端主动发送握手请求: {SessionId}");
                    // 客户端模式：主动发送握手请求
                    
                    // 立即发送握手请求
                    var handshakeData = Encoding.UTF8.GetBytes("HELLO_DTLS");
                    await Task.Run(() => _sharedSocket!.SendTo(handshakeData, _remoteEndPoint));
                    _logger.LogDebug($"发送DTLS握手请求: {SessionId}");
                    
                    // 等待握手完成（最多等待15秒）
                    var handshakeTimeout = TimeSpan.FromSeconds(15);
                    var startTime = DateTime.Now;
                    var retryCount = 0;
                    const int maxRetries = 3;
                    
                    while (!_dtlsHandler.IsHandshakeComplete)
                    {
                        if (DateTime.Now - startTime > handshakeTimeout)
                        {
                            _logger.LogError($"DTLS握手超时: {SessionId}, 握手状态: {_dtlsHandler.IsHandshakeComplete}");
                            throw new TimeoutException($"DTLS握手超时: {SessionId}");
                        }
                        
                        // 每5秒重发一次握手请求，最多重试3次
                        if (retryCount < maxRetries && (DateTime.Now - startTime).TotalSeconds >= retryCount * 5)
                        {
                            await Task.Run(() => _sharedSocket!.SendTo(handshakeData, _remoteEndPoint));
                            _logger.LogDebug($"重发DTLS握手请求 (重试 {retryCount + 1}/{maxRetries}): {SessionId}");
                            retryCount++;
                        }
                        
                        await Task.Delay(500); // 等待500毫秒再检查
                    }
                }
                
                _logger.LogDebug($"DTLS握手完成: {SessionId}");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"DTLS握手失败: {SessionId}");
                throw;
            }
        }

        /// <summary>
        /// 生成会话ID
        /// </summary>
        private string GenerateSessionId()
        {
            return $"P2P-{_localPort}-{_remoteEndPoint}".Replace(":", "-").Replace(".", "-");
        }

        /// <summary>
        /// 断开连接
        /// </summary>
        public void Disconnect()
        {
            if (!_isConnected || _isDisposed) return;

            _isConnected = false;
            
            // 触发断开事件
            var sessionInfo = new P2PUdpSessionInfo
            {
                SessionId = SessionId,
                RemoteEndPoint = _remoteEndPoint.ToString(),
                LocalEndPoint = $"0.0.0.0:{_localPort}",
                IsEncrypted = _enableDtls,
                ConnectedTime = DateTime.Now,
                LastActivityTime = DateTime.Now
            };
            
            SessionDisconnected?.Invoke(this, new P2PSessionDisconnectedEventArgs(sessionInfo));
            
            _logger.LogInformation($"P2P会话已断开: {SessionId}");
        }

        public void Dispose()
        {
            if (!_isDisposed)
            {
                Disconnect();
                
                // 只有当这个会话创建了Socket时才释放它
                if (_sharedSocket != null && _sharedSocket.IsBound)
                {
                    // 检查是否还有其他会话在使用这个Socket
                    // 这里需要更复杂的引用计数机制，暂时简单处理
                    _sharedSocket?.Close();
                    _sharedSocket?.Dispose();
                }
                
                _dtlsHandler?.Reset();
                _dtlsHandler = null;
                
                _isDisposed = true;
            }
        }
    }
}