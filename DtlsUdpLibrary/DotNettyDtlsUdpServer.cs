using System;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 基于DotNetty的DTLS UDP服务器类
    /// </summary>
    public class DotNettyDtlsUdpServer : IDisposable
    {
        private readonly int                                       _port;
        private readonly bool                                      _enableDtls;
        private readonly X509Certificate2?                         _certificate;
        private readonly IUdpTransport                             _udpTransport;
        private readonly ConcurrentDictionary<string, UdpSession>  _sessions     = new ConcurrentDictionary<string, UdpSession>();
        private readonly ConcurrentDictionary<string, DtlsHandler> _dtlsHandlers = new ConcurrentDictionary<string, DtlsHandler>();
        private          bool                                      _isRunning;
        private          bool                                      _isDisposed;

        // 事件定义
        public event EventHandler<ClientConnectedEventArgs>?    ClientConnected;
        public event EventHandler<ClientDisconnectedEventArgs>? ClientDisconnected;
        public event EventHandler<MessageReceivedEventArgs>?    MessageReceived;

        public bool ValidateDtlsEncryption()
        {
            // 使用配置选项生成密钥和IV
            byte[] testKey         = DtlsCryptoHelper.GenerateRandomKey(_encryptionOptions);
            byte[] testIv          = DtlsCryptoHelper.GenerateRandomIV(_encryptionOptions);
            string originalMessage = "This is a test message for DTLS encryption";
            byte[] messageBytes    = Encoding.UTF8.GetBytes(originalMessage);

            try
            {
                // 测试加密
                byte[] encryptedData = DtlsCryptoHelper.EncryptAes(messageBytes, testKey, testIv, _encryptionOptions);

                // 测试解密
                byte[] decryptedData    = DtlsCryptoHelper.DecryptAes(encryptedData, testKey, testIv, _encryptionOptions);
                string decryptedMessage = Encoding.UTF8.GetString(decryptedData);

                // 验证解密后的消息与原始消息是否一致
                return originalMessage == decryptedMessage;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"DTLS加密验证失败: {ex.Message}");
                return false;
            }
        }

        private readonly DtlsEncryptionOptions? _encryptionOptions;
        private readonly DtlsHandshakeOptions?  _handshakeOptions;

        /// <summary>
        /// 构造函数
        /// </summary>
        public DotNettyDtlsUdpServer(int port, bool enableDtls = false, X509Certificate2? certificate = null) : this(port, enableDtls, certificate, null, null) { }

        /// <summary>
        /// 支持加密参数配置的构造函数
        /// </summary>
        public DotNettyDtlsUdpServer(int                    port,
                                     bool                   enableDtls        = false,
                                     X509Certificate2?      certificate       = null,
                                     DtlsEncryptionOptions? encryptionOptions = null,
                                     DtlsHandshakeOptions?  handshakeOptions  = null)
        {
            _port                         =  port;
            _enableDtls                   =  enableDtls;
            _isRunning                    =  false;
            _isDisposed                   =  false;
            _udpTransport                 =  new DotNettyUdpTransportImpl();
            _udpTransport.MessageReceived += OnMessageReceived;
            _encryptionOptions            =  encryptionOptions;
            _handshakeOptions             =  handshakeOptions;

            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls)
            {
                if (certificate != null) { _certificate = certificate; }
                else
                {
                    // 使用配置选项生成证书
                    _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate($"DtlsUdpServer_{port}", _encryptionOptions);
                }
            }
        }

        /// <summary>
        /// 启动服务器
        /// </summary>
        public async Task StartAsync()
        {
            if (_isDisposed) throw new ObjectDisposedException(nameof(DotNettyDtlsUdpServer));
            if (_isRunning) return;

            await _udpTransport.StartAsync(_port);
            _isRunning = true;
        }

        /// <summary>
        /// 停止服务器
        /// </summary>
        public async Task StopAsync()
        {
            if (!_isRunning || _isDisposed) return;

            await _udpTransport.StopAsync();
            _isRunning = false;

            // 清理所有会话
            foreach (var session in _sessions.Values) session.Dispose();
            _sessions.Clear();
            _dtlsHandlers.Clear();
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        private void OnMessageReceived(object? sender, UdpMessageReceivedEventArgs e)
        {
            if (_isDisposed || !_isRunning) return;

            byte[] data = e.Data;
            if (e.RemoteEndPoint is IPEndPoint ipEndPoint)
            {
                string clientId = ipEndPoint.ToString();

                // 检查并创建会话
                if (!_sessions.ContainsKey(clientId))
                {
                    var newSession = new UdpSession(null, ipEndPoint);
                    _sessions.TryAdd(clientId, newSession);

                    // 创建DTLS处理器（如果启用）
                    if (_enableDtls && _certificate != null)
                    {
                        var handler = new DtlsHandler(_certificate, true, _handshakeOptions, _encryptionOptions);
                        _dtlsHandlers.TryAdd(clientId, handler);
                        newSession.SetDtlsHandler(handler);
                    }

                    // 触发连接事件
                    ClientConnected?.Invoke(this, new ClientConnectedEventArgs(newSession));
                }

                // 处理数据
                if (_sessions.TryGetValue(clientId, out UdpSession? session))
                {
                    session.LastActivityTime = DateTime.Now;

                    // DTLS数据处理
                    if (_enableDtls && _dtlsHandlers.TryGetValue(clientId, out DtlsHandler? handler))
                    {
                        var processedData = handler.ProcessData(data);
                        if (processedData        != null
                         && processedData.Length > 0)
                        {
                            string message = Encoding.UTF8.GetString(processedData);
                            // 使用服务器模式的构造函数（session在前，message在后）
                            MessageReceived?.Invoke(this, new MessageReceivedEventArgs(session, message));
                        }
                    }
                    else
                    {
                        // 非加密数据处理
                        string message = Encoding.UTF8.GetString(data);
                        // 使用服务器模式的构造函数（session在前，message在后）
                        MessageReceived?.Invoke(this, new MessageReceivedEventArgs(session, message));
                    }
                }
            }
        }

        /// <summary>
        /// 发送数据到指定会话
        /// </summary>
        public async Task SendToSessionAsync(string sessionId, byte[] data)
        {
            if (_isDisposed) throw new ObjectDisposedException(nameof(DotNettyDtlsUdpServer));
            if (!_isRunning) throw new InvalidOperationException("服务器未运行");

            // 查找会话
            var session = _sessions.Values.FirstOrDefault(s => s.Id == sessionId);
            if (session == null) throw new ArgumentException($"会话ID不存在: {sessionId}");

            string clientKey = session.RemoteEndPoint.ToString();
            byte[] sendData  = data;

            // DTLS加密（如果启用）
            if (_enableDtls && _dtlsHandlers.TryGetValue(clientKey, out DtlsHandler? handler))
            {
                try { sendData = handler.Encrypt(data); }
                catch (InvalidOperationException)
                {
                    // 握手未完成时发送握手请求
                    sendData = Encoding.UTF8.GetBytes("HELLO_DTLS");
                }
            }

            // 发送数据
            if (session.RemoteEndPoint is IPEndPoint ipEndPoint) { await _udpTransport.SendAsync(ipEndPoint, sendData); }
        }

        /// <summary>
        /// 根据ID查找会话
        /// </summary>
        public UdpSession? FindSessionById(string sessionId) => _sessions.Values.FirstOrDefault(s => s.Id == sessionId);

        /// <summary>
        /// 断开指定会话
        /// </summary>
        public void DisconnectSession(string sessionId)
        {
            var sessionEntry = _sessions.FirstOrDefault(s => s.Value.Id == sessionId);
            if (sessionEntry.Value != null)
            {
                _sessions.TryRemove(sessionEntry.Key, out _);
                _dtlsHandlers.TryRemove(sessionEntry.Key, out _);

                ClientDisconnected?.Invoke(this, new ClientDisconnectedEventArgs(sessionEntry.Value));
                sessionEntry.Value.Dispose();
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
                await StopAsync();
                _udpTransport.Dispose();
            }
        }
    }
}