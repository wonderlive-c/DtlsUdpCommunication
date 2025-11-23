using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS UDP服务器类
    /// </summary>
    public class DtlsUdpServer : IDisposable
    {
        private readonly int _port;
        private Socket? _socket;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private readonly ConcurrentDictionary<string, UdpSession> _sessions = new ConcurrentDictionary<string, UdpSession>();
        private readonly ConcurrentDictionary<string, DtlsHandler> _dtlsHandlers = new ConcurrentDictionary<string, DtlsHandler>();
        private byte[] _buffer = new byte[65536];
        private bool _isRunning;
        private bool _isDisposed;

        // 事件定义
        public event EventHandler<ClientConnectedEventArgs>? ClientConnected;
        public event EventHandler<ClientDisconnectedEventArgs>? ClientDisconnected;
        public event EventHandler<MessageReceivedEventArgs>? MessageReceived;

        public bool ValidateDtlsEncryption()
        {
            // 使用配置选项生成密钥和IV
            byte[] testKey = DtlsCryptoHelper.GenerateRandomKey(_encryptionOptions);
            byte[] testIv = DtlsCryptoHelper.GenerateRandomIV(_encryptionOptions);
            string originalMessage = "This is a test message for DTLS encryption"; 
            byte[] messageBytes = Encoding.UTF8.GetBytes(originalMessage);
            
            try
            {   
                // 测试加密
                byte[] encryptedData = DtlsCryptoHelper.EncryptAes(messageBytes, testKey, testIv, _encryptionOptions);
                
                // 测试解密
                byte[] decryptedData = DtlsCryptoHelper.DecryptAes(encryptedData, testKey, testIv, _encryptionOptions);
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
        private readonly DtlsHandshakeOptions? _handshakeOptions;
        
        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="port">监听端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（如果不提供，将自动生成）</param>
        public DtlsUdpServer(int port, bool enableDtls = false, X509Certificate2? certificate = null)
            : this(port, enableDtls, certificate, null, null)
        {
        }
        
        /// <summary>
        /// 支持加密参数配置的构造函数
        /// </summary>
        /// <param name="port">监听端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（如果不提供，将自动生成）</param>
        /// <param name="encryptionOptions">加密选项</param>
        /// <param name="handshakeOptions">握手选项</param>
        public DtlsUdpServer(int port, bool enableDtls = false, X509Certificate2? certificate = null, 
            DtlsEncryptionOptions? encryptionOptions = null, DtlsHandshakeOptions? handshakeOptions = null)
        {
            _port = port;
            _enableDtls = enableDtls;
            _isRunning = false;
            _isDisposed = false;
            _encryptionOptions = encryptionOptions;
            _handshakeOptions = handshakeOptions;
            
            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls)
            {
                if (certificate != null)
                {
                    _certificate = certificate;
                }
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
        public void Start()
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DtlsUdpServer));

            if (_isRunning)
                return;

            try
            {
                // 创建UDP套接字
                _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                
                // 绑定到端口
                _socket.Bind(new IPEndPoint(IPAddress.Any, _port));
                
                _isRunning = true;
                Console.WriteLine($"UDP服务器已启动，监听端口: {_port}，加密模式: {(_enableDtls ? "DTLS加密" : "未加密")}");
                
                // 开始接收数据
                StartReceive();
            }
            catch (Exception ex)
            {
                throw new Exception($"服务器启动失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 开始接收数据
        /// </summary>
        private void StartReceive()
        {
            EndPoint sender = new IPEndPoint(IPAddress.Any, 0);
            _socket.BeginReceiveFrom(_buffer, 0, _buffer.Length, SocketFlags.None, ref sender, ReceiveCallback, sender);
        }

        /// <summary>
        /// 接收回调
        /// </summary>
        private void ReceiveCallback(IAsyncResult ar)
        {
            if (_isDisposed || !_isRunning)
                return;

            try
            {
                EndPoint sender = (EndPoint)ar.AsyncState;
                int bytesRead = _socket.EndReceiveFrom(ar, ref sender);
                
                if (bytesRead > 0)
                {
                    byte[] data = new byte[bytesRead];
                    Array.Copy(_buffer, data, bytesRead);
                    
                    // 处理收到的数据
                    HandleReceivedData(data, sender);
                }
                
                // 继续接收
                StartReceive();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"接收数据错误: {ex.Message}");
                if (!_isDisposed && _isRunning)
                {
                    StartReceive();
                }
            }
        }

        /// <summary>
        /// 处理收到的数据
        /// </summary>
        private void HandleReceivedData(byte[] data, EndPoint sender)
        {
            string clientId = sender.ToString();
            
            // 检查是否是新客户端
            if (!_sessions.ContainsKey(clientId))
            {
                // 创建新会话（使用正确的构造函数）
                UdpSession session = new UdpSession(_socket, sender);
                _sessions.TryAdd(clientId, session);
                
                // 如果启用了DTLS，为客户端创建DTLS处理器
                if (_enableDtls)
                {
                    DtlsHandler dtlsHandler = new DtlsHandler(_certificate, true, _handshakeOptions, _encryptionOptions);
                    _dtlsHandlers.TryAdd(clientId, dtlsHandler);
                    // 设置会话的DTLS处理器
                    session.SetDtlsHandler(dtlsHandler);
                }
                
                // 触发客户端连接事件
                OnClientConnected(session);
                Console.WriteLine($"新客户端连接: {clientId}");
            }
            
            UdpSession clientSession = _sessions[clientId];
            // 直接更新LastActivityTime属性，而不是调用不存在的方法
            clientSession.LastActivityTime = DateTime.Now;
            
            if (_enableDtls && _dtlsHandlers.ContainsKey(clientId))
            {
                DtlsHandler dtlsHandler = _dtlsHandlers[clientId];
                
                // 检查是否是握手请求
                string potentialHandshake = Encoding.UTF8.GetString(data);
                if (potentialHandshake == "HELLO_DTLS")
                {
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器收到来自客户端 {clientId} 的HELLO_DTLS握手请求");
                    
                    // 响应握手请求
                    byte[] response = Encoding.UTF8.GetBytes("HELLO_DTLS_ACK");
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器发送HELLO_DTLS_ACK响应给客户端 {clientId}");
                    SendToClient(sender, response);
                    
                    // 标记握手完成
                    dtlsHandler.IsHandshakeComplete = true;
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器与客户端 {clientId} 的DTLS握手完成");
                }
                else if (potentialHandshake == "HELLO_DTLS_ACK")
                {
                    // 客户端确认握手完成
                    dtlsHandler.IsHandshakeComplete = true;
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器收到客户端 {clientId} 的握手确认，握手完成");
                }
                else
                {
                    // 处理加密数据
                    byte[] processedData = dtlsHandler.ProcessData(data);
                    
                    if (dtlsHandler.IsHandshakeComplete && processedData != null)
                    {
                        // 握手已完成，处理消息
                        string message = Encoding.UTF8.GetString(processedData);
                        OnMessageReceived(message, clientSession);
                    }
                }
            }
            else
            {
                // 不使用DTLS，直接处理消息
                string message = Encoding.UTF8.GetString(data);
                OnMessageReceived(message, clientSession);
            }
        }

        /// <summary>
        /// 发送消息给所有客户端
        /// </summary>
        /// <param name="message">要发送的消息</param>
        public async Task BroadcastMessageAsync(string message)
        {
            if (!_isRunning || _isDisposed)
                throw new InvalidOperationException("服务器未运行");

            try
            {
                byte[] data = Encoding.UTF8.GetBytes(message);
                
                foreach (var session in _sessions.Values)
                {
                    await SendToSessionAsync(session, data);
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"广播消息失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送消息给指定客户端
        /// </summary>
        /// <param name="clientId">客户端ID</param>
        /// <param name="message">要发送的消息</param>
        public async Task SendToClientAsync(string clientId, string message)
        {
            if (!_isRunning || _isDisposed)
                throw new InvalidOperationException("服务器未运行");

            if (!_sessions.ContainsKey(clientId))
                throw new ArgumentException($"客户端不存在: {clientId}");

            try
            {
                UdpSession session = _sessions[clientId];
                byte[] data = Encoding.UTF8.GetBytes(message);
                
                await SendToSessionAsync(session, data);
            }
            catch (Exception ex)
            {
                throw new Exception($"发送消息失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送数据给指定会话
        /// </summary>
        private async Task SendToSessionAsync(UdpSession session, byte[] data)
        {
            string clientId = session.Id;
            
            // 如果启用了DTLS且握手已完成，加密数据
            if (_enableDtls && _dtlsHandlers.ContainsKey(clientId))
            {
                DtlsHandler dtlsHandler = _dtlsHandlers[clientId];
                if (dtlsHandler.IsHandshakeComplete)
                {
                    data = dtlsHandler.Encrypt(data);
                }
            }
            
            await Task.Run(() =>
            {
                SendToClient(session.RemoteEndPoint, data);
            });
        }

        /// <summary>
        /// 发送数据给指定客户端端点
        /// </summary>
        internal void SendToClient(EndPoint remoteEndPoint, byte[] data)
        {
            try
            {
                _socket.SendTo(data, remoteEndPoint);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"发送数据错误: {ex.Message}");
            }
        }

        /// <summary>
        /// 断开客户端连接
        /// </summary>
        /// <param name="clientId">客户端ID</param>
        public void DisconnectClient(string? clientId)
        {
            if (_sessions.TryRemove(clientId, out UdpSession session))
            {
                _dtlsHandlers.TryRemove(clientId, out _);
                
                // 触发客户端断开连接事件
                OnClientDisconnected(session);
                Console.WriteLine($"客户端断开连接: {clientId}");
            }
        }

        /// <summary>
        /// 停止服务器
        /// </summary>
        public void Stop()
        {
            if (!_isRunning || _isDisposed)
                return;

            _isRunning = false;
            
            if (_socket != null)
            {
                _socket.Close();
                _socket = null;
            }
            
            // 清理所有会话和处理器
            _sessions.Clear();
            _dtlsHandlers.Clear();
            
            Console.WriteLine("UDP服务器已停止");
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            if (!_isDisposed)
            {
                Stop();
                _isDisposed = true;
            }
        }

        /// <summary>
        /// 触发客户端连接事件
        /// </summary>
        private void OnClientConnected(UdpSession session)
        {
            ClientConnected?.Invoke(this, new ClientConnectedEventArgs(session));
        }

        /// <summary>
        /// 触发客户端断开连接事件
        /// </summary>
        private void OnClientDisconnected(UdpSession session)
        {
            ClientDisconnected?.Invoke(this, new ClientDisconnectedEventArgs(session));
        }

        /// <summary>
        /// 触发消息接收事件
        /// </summary>
        private void OnMessageReceived(string message, UdpSession session)
        {
            // 使用正确的构造函数参数顺序（session在前，message在后）
            MessageReceived?.Invoke(this, new MessageReceivedEventArgs(session, message));
        }

        /// <summary>
        /// 检查服务器是否正在运行
        /// </summary>
        public bool IsRunning => _isRunning;

        /// <summary>
        /// 是否启用DTLS
        /// </summary>
        public bool IsDtlsEnabled => _enableDtls;

        /// <summary>
        /// 获取连接的客户端数量
        /// </summary>
        public int ConnectedClientsCount => _sessions.Count;

        /// <summary>
        /// 获取所有连接的会话
        /// </summary>
        public ConcurrentDictionary<string, UdpSession> Sessions => _sessions;
    }
}