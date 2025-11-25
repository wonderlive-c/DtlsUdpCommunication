using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DtlsUdpLibrary;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DtlsUdpBlazorApp.Services
{
    /// <summary>
    /// P2P UDP会话信息
    /// </summary>
    public class P2PUdpSessionInfo
    {
        public required string SessionId { get; set; }
        public required string RemoteEndPoint { get; set; }
        public required string LocalEndPoint { get; set; }
        public bool IsEncrypted { get; set; }
        public DateTime ConnectedTime { get; set; }
        public DateTime LastActivityTime { get; set; }
        public bool IsActive { get; set; } = true;

        public string Status => IsEncrypted ? "加密连接" : "未加密连接";
        public string ConnectionDuration => (DateTime.Now - ConnectedTime).ToString(@"hh\:mm\:ss");
    }

    /// <summary>
    /// P2P UDP通信服务 - 实现真正的对等网络通信
    /// </summary>
    public class P2PUdpCommunicationService(ILogger<P2PUdpCommunicationService> logger) : IHostedService, IDisposable
    {
        private readonly ILogger<P2PUdpCommunicationService> _logger = logger;
        private readonly ConcurrentDictionary<string, P2PUdpSessionInfo> _sessionInfos = new();
        private readonly object                                          _lock         = new object();
        private          bool                                            _isDisposed   = false;

        // 本地监听端口
        private int _localPort = 5000;
        private bool _enableDtls = false;
        private X509Certificate2? _certificate;
        
        // 新增：使用新的分层架构
        private IUdpTransport? _udpTransport;
        private ISessionHandler? _sessionHandler;

        // 通信统计数据
        private long _totalBytesSent = 0;
        private long _totalBytesReceived = 0;
        private int _totalMessagesSent = 0;
        private int _totalMessagesReceived = 0;

        // 事件
        public event EventHandler<P2PSessionConnectedEventArgs>? SessionConnected;
        public event EventHandler<P2PSessionDisconnectedEventArgs>? SessionDisconnected;
        public event EventHandler<P2PMessageReceivedEventArgs>? MessageReceived;

        /// <summary>
        /// 获取或设置本地监听端口
        /// </summary>
        public int LocalPort
        {
            get => _localPort;
            set
            {
                if (_localPort != value)
                {
                    _localPort = value;
                    logger.LogInformation($"本地端口已设置为: {_localPort}");
                }
            }
        }

        /// <summary>
        /// 获取或设置是否启用DTLS加密
        /// </summary>
        public bool EnableDtls
        {
            get => _enableDtls;
            set
            {
                if (_enableDtls != value)
                {
                    _enableDtls = value;
                    logger.LogInformation($"DTLS加密已{(value ? "启用" : "禁用")}");
                }
            }
        }

        /// <summary>
        /// 获取服务是否正在运行
        /// </summary>
        public bool IsServiceRunning => _udpTransport != null;

        /// <summary>
        /// 设置证书
        /// </summary>
        public Task SetCertificateAsync(X509Certificate2 certificate)
        {
            lock (_lock)
            {
                _certificate = certificate;
            }
            logger.LogInformation("证书已设置");
            return Task.CompletedTask;
        }

        /// <summary>
        /// 启动P2P通信服务
        /// </summary>
        public async Task StartAsync(CancellationToken cancellationToken)
        {
            // 不自动启动，等待手动调用StartP2PService方法
            logger.LogInformation("P2P UDP通信服务已初始化，等待手动启动");
        }

        /// <summary>
        /// 手动启动P2P通信服务
        /// </summary>
        public async Task StartP2PServiceAsync(int localPort)
        {
            if (_udpTransport != null)
            {
                _logger.LogWarning("P2P UDP通信服务已经在运行中");
                return;
            }

            _localPort = localPort;
            _logger.LogInformation($"手动启动P2P UDP通信服务，端口: {_localPort}");
            
            // 生成默认证书（如果需要）
            if (_enableDtls && _certificate == null)
            {
                _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate("P2P-UDP-Node");
                _logger.LogInformation("已生成默认自签名证书");
            }

            // 创建UDP传输层 - 使用DotNettyUdpTransportImpl
            try
            {
                // 由于DotNettyUdpTransportImpl是internal类，使用反射创建实例
                var transportType = typeof(IUdpTransport).Assembly.GetType("DtlsUdpLibrary.DotNettyUdpTransportImpl");
                if (transportType != null)
                {
                    _udpTransport = (IUdpTransport)Activator.CreateInstance(transportType);
                    _logger.LogInformation("UDP传输层初始化成功");
                    
                    // 订阅消息接收事件
                    if (_udpTransport != null)
                    {
                        // 由于我们使用_sessionHandler处理消息，这里不需要直接订阅_udpTransport.MessageReceived
                        // _udpTransport会在_sessionHandler初始化时被订阅
                    }
                }
                else
                {
                    _logger.LogError("无法找到DotNettyUdpTransportImpl类型");
                    throw new InvalidOperationException("无法初始化UDP传输层");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "初始化UDP传输层失败");
                throw;
            }
            
            // 创建会话处理器
            _sessionHandler = new DtlsSessionHandler();
            await _sessionHandler.InitializeAsync(_udpTransport);
            
            // 注册会话处理器事件
            _sessionHandler.SessionMessageReceived += OnSessionMessageReceived;
            _sessionHandler.SessionStatusChanged += OnSessionStatusChanged;

            _logger.LogInformation("P2P UDP通信服务已手动启动");
        }

        /// <summary>
        /// 停止P2P通信服务
        /// </summary>
        public async Task StopAsync(CancellationToken cancellationToken)
        {
            // 不自动停止，等待手动调用StopP2PServiceAsync方法
            _logger.LogInformation("P2P UDP通信服务已停止（自动停止）");
        }

        /// <summary>
        /// 手动停止P2P通信服务
        /// </summary>
        public async Task StopP2PServiceAsync()
        {
            if (_udpTransport == null)
            {
                logger.LogWarning("P2P UDP通信服务未运行");
                return;
            }

            logger.LogInformation("手动停止P2P UDP通信服务");
            
            // 断开所有会话
            foreach (var sessionId in _sessionInfos.Keys.ToList())
            {
                if (_sessionHandler != null)
            {
                await _sessionHandler.DisconnectSessionAsync(sessionId);
            }
            }
            _sessionInfos.Clear();

            // 取消订阅事件
            if (_sessionHandler != null)
            {
   // 注销事件
            _sessionHandler.SessionMessageReceived -= OnSessionMessageReceived;
            _sessionHandler.SessionStatusChanged -= OnSessionStatusChanged;
            }

            // 关闭UDP传输层
            await _udpTransport.StopAsync();
            if (_udpTransport is IDisposable disposableTransport)
            {
                disposableTransport.Dispose();
            }
            
            _udpTransport = null;
            _sessionHandler = null;

            logger.LogInformation("P2P UDP通信服务已手动停止");
        }

        /// <summary>
        /// 创建新的P2P会话
        /// </summary>
        /// <param name="remoteIp">远程IP地址</param>
        /// <param name="remotePort">远程端口</param>
        /// <returns>会话ID</returns>
        public async Task<string> CreateSessionAsync(string remoteIp, int remotePort)
        {
            if (!IsServiceRunning)
            {
                throw new InvalidOperationException("P2P通信服务未启动，请先启动服务");
            }

            var remoteEndPoint = new IPEndPoint(IPAddress.Parse(remoteIp), remotePort);
            var sessionId = GenerateSessionId(remoteEndPoint);

            if (_sessionInfos.ContainsKey(sessionId))
            {
                logger.LogWarning($"会话已存在: {sessionId}");
                return sessionId;
            }

            try
            {
                // 使用会话处理器创建会话
                var session = await _sessionHandler!.CreateSessionAsync(remoteEndPoint);
                
                // 使用会话处理器返回的实际会话ID
                sessionId = session.SessionId;
                
                // 仅当会话信息不存在时才创建并触发事件
                if (!_sessionInfos.ContainsKey(sessionId))
                {
                    var sessionInfo = new P2PUdpSessionInfo
                    {
                        SessionId = sessionId,
                        RemoteEndPoint = remoteEndPoint.ToString(),
                        LocalEndPoint = $"0.0.0.0:{_localPort}",
                        IsEncrypted = _enableDtls,
                        ConnectedTime = DateTime.Now,
                        LastActivityTime = DateTime.Now
                    };
                    _sessionInfos[sessionId] = sessionInfo;

                    // 触发连接事件
                    SessionConnected?.Invoke(this, new P2PSessionConnectedEventArgs(sessionInfo));
                }

                logger.LogInformation($"创建P2P会话成功: {sessionId}");
                return sessionId;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, $"创建P2P会话失败: {remoteEndPoint}");
                throw;
            }
        }

        /// <summary>
        /// 发送消息到指定会话
        /// </summary>
        public async Task SendMessageAsync(string sessionId, string message)
        {
            if (!_sessionInfos.TryGetValue(sessionId, out var _))
            {
                throw new InvalidOperationException($"会话不存在: {sessionId}");
            }

            try
            {
                // 将字符串消息转换为字节数组
                var messageBytes = Encoding.UTF8.GetBytes(message);
                
                // 使用会话处理器发送消息
                await _sessionHandler!.SendMessageAsync(sessionId, messageBytes);
                
                _totalMessagesSent++;
                _totalBytesSent += messageBytes.Length;

                // 更新会话活动时间
                if (_sessionInfos.TryGetValue(sessionId, out var sessionInfo))
                {
                    sessionInfo.LastActivityTime = DateTime.Now;
                }

                logger.LogDebug($"发送消息到会话 {sessionId}: {message}");
            }
            catch (Exception ex)
            {
                logger.LogError(ex, $"发送消息失败: {sessionId}");
                throw;
            }
        }

        /// <summary>
        /// 断开指定会话
        /// </summary>
        public async Task DisconnectSessionAsync(string sessionId)
        {
            if (!_sessionInfos.ContainsKey(sessionId))
            {
                logger.LogWarning($"会话不存在: {sessionId}");
                return;
            }

            try
            {
                // 使用会话处理器关闭会话
                await _sessionHandler!.DisconnectSessionAsync(sessionId);
                
                if (_sessionInfos.TryRemove(sessionId, out var sessionInfo))
                {
                    sessionInfo.IsActive = false;
                    SessionDisconnected?.Invoke(this, new P2PSessionDisconnectedEventArgs(sessionInfo));
                }

                logger.LogInformation($"已断开会话: {sessionId}");
            }
            catch (Exception ex)
            {
                logger.LogError(ex, $"断开会话失败: {sessionId}");
                throw;
            }
        }

        /// <summary>
        /// 获取所有活跃会话
        /// </summary>
        public List<P2PUdpSessionInfo> GetActiveSessions()
        {
            // 同步会话信息，确保被动接收的会话也被包含在内
            SyncSessionInfo();
            return _sessionInfos.Values.Where(s => s.IsActive).ToList();
        }
        
        /// <summary>
        /// 同步会话信息，确保被动接收的会话也被包含在内
        /// </summary>
        private void SyncSessionInfo()
        {
            if (_sessionHandler == null) return;
            
            // 获取会话处理器中的所有活跃会话
            foreach (var session in _sessionHandler.ActiveSessions)
            {
                // 如果会话信息不存在，则创建新的
                if (!_sessionInfos.ContainsKey(session.Value.SessionId))
                {
                    var sessionInfo = new P2PUdpSessionInfo
                    {
                        SessionId = session.Value.SessionId,
                        RemoteEndPoint = session.Value.RemoteEndPoint.ToString(),
                        LocalEndPoint = $"0.0.0.0:{_localPort}",
                        IsEncrypted = _enableDtls,
                        ConnectedTime = DateTime.Now,
                        LastActivityTime = DateTime.Now
                    };
                    _sessionInfos[session.Value.SessionId] = sessionInfo;
                    
                    // 触发连接事件
                    SessionConnected?.Invoke(this, new P2PSessionConnectedEventArgs(sessionInfo));
                    
                    logger.LogInformation($"被动接收会话: {session.Value.SessionId} 来自 {session.Value.RemoteEndPoint}");
                }
                else
                {
                    // 更新现有会话的活动时间
                    if (_sessionInfos.TryGetValue(session.Value.SessionId, out var existingSessionInfo))
                    {
                        existingSessionInfo.LastActivityTime = DateTime.Now;
                    }
                }
            }
        }

        /// <summary>
        /// 获取通信统计信息
        /// </summary>
        public (long bytesSent, long bytesReceived, int messagesSent, int messagesReceived) GetStatistics()
        {
            return (_totalBytesSent, _totalBytesReceived, _totalMessagesSent, _totalMessagesReceived);
        }

        /// <summary>
        /// 生成会话ID
        /// </summary>
        private string GenerateSessionId(EndPoint remoteEndPoint)
        {
            return $"P2P-{_localPort}-{remoteEndPoint}".Replace(":", "-").Replace(".", "-");
        }

        /// <summary>
        /// 处理会话消息接收
        /// </summary>
        private void OnSessionMessageReceived(object? sender, SessionMessageReceivedEventArgs e)
        {
            // 将字节数组转换为字符串消息
            string message = Encoding.UTF8.GetString(e.Message);
            
            _totalMessagesReceived++;
            _totalBytesReceived += e.Message.Length;

            // 更新会话活动时间
            if (_sessionInfos.TryGetValue(e.SessionId, out var sessionInfo))
            {
                sessionInfo.LastActivityTime = DateTime.Now;
            }

            // 创建P2P消息事件参数
            var p2pMessageArgs = new P2PMessageReceivedEventArgs(
                e.SessionId,
                message,
                sessionInfo?.RemoteEndPoint ?? "Unknown"
            );

            MessageReceived?.Invoke(this, p2pMessageArgs);
        }

        /// <summary>
        /// 处理会话状态变更
        /// </summary>
        private void OnSessionStatusChanged(object? sender, SessionStatusChangedEventArgs e)
        {
            switch (e.NewStatus)
            {
                case SessionStatus.Initialized:
                    // 处理会话初始化
                    logger.LogInformation($"会话已初始化: {e.SessionId}");
                    break;
                case SessionStatus.Handshaking:
                    // 处理会话握手
                    logger.LogInformation($"会话正在握手: {e.SessionId}");
                    break;
                case SessionStatus.Connected:
                    // 处理会话建立完成
                    logger.LogInformation($"会话已建立: {e.SessionId}");
                    
                    // 只处理被动接收的会话，避免重复创建
                    if (!_sessionInfos.ContainsKey(e.SessionId))
                    {
                        // 查找对应的会话以获取远程端点信息
                        var session = _sessionHandler?.ActiveSessions.FirstOrDefault(s => s.Value.SessionId == e.SessionId).Value;
                        if (session != null)
                        {
                            var sessionInfo = new P2PUdpSessionInfo
                            {
                                SessionId = session.SessionId,
                                RemoteEndPoint = session.RemoteEndPoint.ToString(),
                                LocalEndPoint = $"0.0.0.0:{_localPort}",
                                IsEncrypted = _enableDtls,
                                ConnectedTime = DateTime.Now,
                                LastActivityTime = DateTime.Now
                            };
                            _sessionInfos[session.SessionId] = sessionInfo;
                            
                            // 触发连接事件
                            SessionConnected?.Invoke(this, new P2PSessionConnectedEventArgs(sessionInfo));
                            
                            logger.LogInformation($"成功接收被动会话: {session.SessionId} 来自 {session.RemoteEndPoint}");
                        }
                    }
                    break;
                case SessionStatus.Closed:
                    // 处理会话关闭
                    if (_sessionInfos.TryGetValue(e.SessionId, out var existingSessionInfo))
                    {
                        existingSessionInfo.IsActive = false;
                        SessionDisconnected?.Invoke(this, new P2PSessionDisconnectedEventArgs(existingSessionInfo));
                        _sessionInfos.TryRemove(e.SessionId, out _);
                    }
                    break;
                case SessionStatus.Failed:
                    // 处理会话失败
                    logger.LogError($"会话失败: {e.SessionId}");
                    if (_sessionInfos.TryGetValue(e.SessionId, out var failedInfo))
                    {
                        failedInfo.IsActive = false;
                        SessionDisconnected?.Invoke(this, new P2PSessionDisconnectedEventArgs(failedInfo));
                        _sessionInfos.TryRemove(e.SessionId, out _);
                    }
                    break;
            }
        }

        /// <summary>
        /// 处理会话断开（保留用于兼容性）
        /// </summary>
        private void OnSessionDisconnected(object? sender, P2PSessionDisconnectedEventArgs e)
        {
            _sessionInfos.TryRemove(e.SessionInfo.SessionId, out _);
            
            SessionDisconnected?.Invoke(this, e);
        }

        public void Dispose()
        {
            if (!_isDisposed)
            {
                StopAsync(CancellationToken.None).Wait();
                
                // 确保资源被正确释放
                if (_udpTransport is IDisposable disposableTransport)
                {
                    disposableTransport.Dispose();
                }
                
                _udpTransport = null;
                _sessionHandler = null;
                _isDisposed = true;
            }
        }
    }

    /// <summary>
    /// P2P会话连接事件参数
    /// </summary>
    public class P2PSessionConnectedEventArgs : EventArgs
    {
        public P2PUdpSessionInfo SessionInfo { get; }

        public P2PSessionConnectedEventArgs(P2PUdpSessionInfo sessionInfo)
        {
            SessionInfo = sessionInfo;
        }
    }

    /// <summary>
    /// P2P会话断开事件参数
    /// </summary>
    public class P2PSessionDisconnectedEventArgs : EventArgs
    {
        public P2PUdpSessionInfo SessionInfo { get; }

        public P2PSessionDisconnectedEventArgs(P2PUdpSessionInfo sessionInfo)
        {
            SessionInfo = sessionInfo;
        }
    }

    /// <summary>
    /// P2P消息接收事件参数
    /// </summary>
    public class P2PMessageReceivedEventArgs : EventArgs
    {
        public string SessionId { get; }
        public string Message { get; }
        public string RemoteEndPoint { get; }
        public DateTime ReceivedTime { get; }

        public P2PMessageReceivedEventArgs(string sessionId, string message, string remoteEndPoint)
        {
            SessionId = sessionId;
            Message = message;
            RemoteEndPoint = remoteEndPoint;
            ReceivedTime = DateTime.Now;
        }
    }
}