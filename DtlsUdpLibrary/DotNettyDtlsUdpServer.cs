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
        private readonly int _port;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private readonly DotNettyUdpTransport _udpTransport;
        private readonly ConcurrentDictionary<string, UdpSession> _sessions = new ConcurrentDictionary<string, UdpSession>();
        private readonly ConcurrentDictionary<string, DtlsHandler> _dtlsHandlers = new ConcurrentDictionary<string, DtlsHandler>();
        private bool _isRunning;
        private bool _isDisposed;

        // 事件定义
        public event EventHandler<ClientConnectedEventArgs>? ClientConnected;
        public event EventHandler<ClientDisconnectedEventArgs>? ClientDisconnected;
        public event EventHandler<MessageReceivedEventArgs>? MessageReceived;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="port">监听端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（如果不提供，将自动生成）</param>
        public DotNettyDtlsUdpServer(int port, bool enableDtls = false, X509Certificate2? certificate = null)
        {
            _port = port;
            _enableDtls = enableDtls;
            _isRunning = false;
            _isDisposed = false;
            _udpTransport = new DotNettyUdpTransport(port);
            _udpTransport.MessageReceived += OnMessageReceived;
            
            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls)
            {
                _certificate = certificate ?? DtlsCryptoHelper.GenerateSelfSignedCertificate($"DtlsUdpServer_{port}");
            }
        }

        /// <summary>
        /// 启动服务器
        /// </summary>
        public async Task StartAsync()
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpServer));

            if (_isRunning)
                return;

            try
            {
                await _udpTransport.StartAsync();
                _isRunning = true;
                Console.WriteLine($"基于DotNetty的UDP服务器已启动，监听端口: {_port}，加密模式: {(_enableDtls ? "DTLS加密" : "未加密")}");
            }
            catch (Exception ex)
            {
                throw new Exception($"服务器启动失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 停止服务器
        /// </summary>
        public async Task StopAsync()
        {
            if (!_isRunning || _isDisposed)
                return;

            try
            {
                await _udpTransport.StopAsync();
                _isRunning = false;
                
                // 清理所有会话
                foreach (var session in _sessions.Values)
                {
                    session.Dispose();
                }
                _sessions.Clear();
                _dtlsHandlers.Clear();
                
                Console.WriteLine($"UDP服务器已停止");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"停止服务器时发生错误: {ex.Message}");
            }
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        private void OnMessageReceived(object? sender, UdpMessageReceivedEventArgs e)
        {
            if (_isDisposed || !_isRunning)
                return;

            try
            {
                byte[] data = e.Data;
                EndPoint remoteEndPoint = e.Sender;
                
                string clientId = remoteEndPoint.ToString();
                
                // 检查是否是新客户端
                if (!_sessions.ContainsKey(clientId))
                {
                    // 创建新会话
                    UdpSession session = new UdpSession(null, remoteEndPoint);
                    _sessions.TryAdd(clientId, session);
                    
                    // 如果启用了DTLS，为客户端创建DTLS处理器
                    if (_enableDtls && _certificate != null)
                    {
                        DtlsHandler dtlsHandler = new DtlsHandler(_certificate, true);
                        _dtlsHandlers.TryAdd(clientId, dtlsHandler);
                        session.SetDtlsHandler(dtlsHandler);
                    }
                    
                    // 触发客户端连接事件
                    OnClientConnected(session);
                }
                
                // 获取会话
                if (_sessions.TryGetValue(clientId, out UdpSession? existingSession))
                {
                    // 更新最后活动时间
                    existingSession.LastActivityTime = DateTime.Now;
                    
                    // 处理数据
                    if (_enableDtls && _dtlsHandlers.TryGetValue(clientId, out DtlsHandler? handler))
                    {
                        // 使用DtlsHandler的ProcessData方法处理数据
                        byte[]? processedData = handler.ProcessData(data);
                        if (processedData != null && processedData.Length > 0)
                        {
                            // 触发消息接收事件
                            OnMessageReceived(existingSession, processedData);
                        }
                    }
                    else
                    {
                        // 直接触发消息接收事件
                        OnMessageReceived(existingSession, data);
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理接收到的消息时发生错误: {ex.Message}");
            }
        }

        /// <summary>
        /// 发送数据到指定会话
        /// </summary>
        public async Task SendToSessionAsync(string sessionId, byte[] data)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DotNettyDtlsUdpServer));

            if (!_isRunning)
                throw new InvalidOperationException("服务器未运行");

            try
            {
                // 查找会话
                var session = _sessions.FirstOrDefault(s => s.Value.Id == sessionId).Value;
                if (session == null)
                {
                    throw new ArgumentException($"会话ID不存在: {sessionId}");
                }

                await SendToSessionAsync(session, data);
            }
            catch (Exception ex)
            {
                throw new Exception($"发送消息失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送数据到指定会话
        /// </summary>
        private async Task SendToSessionAsync(UdpSession session, byte[] data)
        {
            string clientId = session.Id;
            
            try
            {
                byte[] sendData = data;
                
                // 如果启用了DTLS，使用正确的Encrypt方法加密数据
                if (_enableDtls && _dtlsHandlers.TryGetValue(session.RemoteEndPoint.ToString(), out DtlsHandler? handler))
                {
                    try
                    {
                        sendData = handler.Encrypt(data);
                    }
                    catch (InvalidOperationException)
                    {
                        // 如果握手未完成，先发送握手请求
                        sendData = Encoding.UTF8.GetBytes("HELLO_DTLS");
                    }
                }
                
                // 使用DotNettyUdpTransport发送数据
                await _udpTransport.SendAsync(session.RemoteEndPoint, sendData);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"发送消息到会话 {clientId} 失败: {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// 根据ID查找会话
        /// </summary>
        public UdpSession? FindSessionById(string sessionId)
        {
            return _sessions.Values.FirstOrDefault(s => s.Id == sessionId);
        }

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
                
                // 触发断开连接事件
                OnClientDisconnected(sessionEntry.Value);
                
                // 释放会话资源
                sessionEntry.Value.Dispose();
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
        private void OnMessageReceived(UdpSession session, byte[] data)
        {
            // 假设MessageReceivedEventArgs构造函数需要字符串参数
            string message = Encoding.UTF8.GetString(data);
            MessageReceived?.Invoke(this, new MessageReceivedEventArgs(message, session.Id));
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