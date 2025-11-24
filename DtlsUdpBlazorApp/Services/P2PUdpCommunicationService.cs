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
    public class P2PUdpCommunicationService : IHostedService, IDisposable
    {
        private readonly ILogger<P2PUdpCommunicationService> _logger;
        private readonly ConcurrentDictionary<string, P2PUdpSession> _sessions = new();
        private readonly ConcurrentDictionary<string, P2PUdpSessionInfo> _sessionInfos = new();
        private readonly object _lock = new object();
        private bool _isDisposed = false;

        // 本地监听端口
        private int _localPort = 5000;
        private bool _enableDtls = false;
        private X509Certificate2? _certificate;
        private Socket? _sharedSocket; // 共享Socket，供所有会话使用

        // 通信统计数据
        private long _totalBytesSent = 0;
        private long _totalBytesReceived = 0;
        private int _totalMessagesSent = 0;
        private int _totalMessagesReceived = 0;

        // 事件
        public event EventHandler<P2PSessionConnectedEventArgs>? SessionConnected;
        public event EventHandler<P2PSessionDisconnectedEventArgs>? SessionDisconnected;
        public event EventHandler<P2PMessageReceivedEventArgs>? MessageReceived;

        public P2PUdpCommunicationService(ILogger<P2PUdpCommunicationService> logger)
        {
            _logger = logger;
        }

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
                    _logger.LogInformation($"本地端口已设置为: {_localPort}");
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
                    _logger.LogInformation($"DTLS加密已{(value ? "启用" : "禁用")}");
                }
            }
        }

        /// <summary>
        /// 获取服务是否正在运行
        /// </summary>
        public bool IsServiceRunning => _sharedSocket != null;

        /// <summary>
        /// 设置证书
        /// </summary>
        public Task SetCertificateAsync(X509Certificate2 certificate)
        {
            lock (_lock)
            {
                _certificate = certificate;
            }
            _logger.LogInformation("证书已设置");
            return Task.CompletedTask;
        }

        /// <summary>
        /// 启动P2P通信服务
        /// </summary>
        public async Task StartAsync(CancellationToken cancellationToken)
        {
            // 不自动启动，等待手动调用StartP2PService方法
            _logger.LogInformation("P2P UDP通信服务已初始化，等待手动启动");
        }

        /// <summary>
        /// 手动启动P2P通信服务
        /// </summary>
        public async Task StartP2PServiceAsync(int localPort)
        {
            if (_sharedSocket != null)
            {
                _logger.LogWarning("P2P UDP通信服务已经在运行中");
                return;
            }

            _localPort = localPort;
            _logger.LogInformation($"手动启动P2P UDP通信服务，端口: {_localPort}");
            
            // 创建共享Socket
            _sharedSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _sharedSocket.Bind(new IPEndPoint(IPAddress.Any, _localPort));
            
            // 生成默认证书（如果需要）
            if (_enableDtls && _certificate == null)
            {
                _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate("P2P-UDP-Node");
                _logger.LogInformation("已生成默认自签名证书");
            }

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
            if (_sharedSocket == null)
            {
                _logger.LogWarning("P2P UDP通信服务未运行");
                return;
            }

            _logger.LogInformation("手动停止P2P UDP通信服务");
            
            // 断开所有会话
            foreach (var session in _sessions.Values)
            {
                session.Dispose();
            }
            _sessions.Clear();
            _sessionInfos.Clear();

            // 关闭共享Socket
            _sharedSocket?.Close();
            _sharedSocket?.Dispose();
            _sharedSocket = null;

            _logger.LogInformation("P2P UDP通信服务已手动停止");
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

            if (_sessions.ContainsKey(sessionId))
            {
                _logger.LogWarning($"会话已存在: {sessionId}");
                return sessionId;
            }

            try
            {
                // 创建会话日志器
                var loggerFactory = LoggerFactory.Create(builder => builder.AddConsole());
                var sessionLogger = loggerFactory.CreateLogger<P2PUdpSession>();
                
                var session = new P2PUdpSession(_localPort, remoteEndPoint, _enableDtls, _certificate, _sharedSocket, sessionLogger);
                session.MessageReceived += OnSessionMessageReceived;
                session.SessionDisconnected += OnSessionDisconnected;

                _sessions[sessionId] = session;
                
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

                _logger.LogInformation($"创建P2P会话成功: {sessionId}");
                return sessionId;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"创建P2P会话失败: {remoteEndPoint}");
                throw;
            }
        }

        /// <summary>
        /// 发送消息到指定会话
        /// </summary>
        public async Task SendMessageAsync(string sessionId, string message)
        {
            if (!_sessions.TryGetValue(sessionId, out var session))
            {
                throw new InvalidOperationException($"会话不存在: {sessionId}");
            }

            try
            {
                await session.SendMessageAsync(message);
                _totalMessagesSent++;
                _totalBytesSent += Encoding.UTF8.GetByteCount(message);

                // 更新会话活动时间
                if (_sessionInfos.TryGetValue(sessionId, out var sessionInfo))
                {
                    sessionInfo.LastActivityTime = DateTime.Now;
                }

                _logger.LogDebug($"发送消息到会话 {sessionId}: {message}");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"发送消息失败: {sessionId}");
                throw;
            }
        }

        /// <summary>
        /// 断开指定会话
        /// </summary>
        public async Task DisconnectSessionAsync(string sessionId)
        {
            if (_sessions.TryRemove(sessionId, out var session))
            {
                session.Dispose();
                
                if (_sessionInfos.TryRemove(sessionId, out var sessionInfo))
                {
                    sessionInfo.IsActive = false;
                    SessionDisconnected?.Invoke(this, new P2PSessionDisconnectedEventArgs(sessionInfo));
                }

                _logger.LogInformation($"已断开会话: {sessionId}");
            }
        }

        /// <summary>
        /// 获取所有活跃会话
        /// </summary>
        public List<P2PUdpSessionInfo> GetActiveSessions()
        {
            return _sessionInfos.Values.Where(s => s.IsActive).ToList();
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
        private void OnSessionMessageReceived(object? sender, P2PMessageReceivedEventArgs e)
        {
            _totalMessagesReceived++;
            _totalBytesReceived += Encoding.UTF8.GetByteCount(e.Message);

            // 更新会话活动时间
            if (_sessionInfos.TryGetValue(e.SessionId, out var sessionInfo))
            {
                sessionInfo.LastActivityTime = DateTime.Now;
            }

            MessageReceived?.Invoke(this, e);
        }

        /// <summary>
        /// 处理会话断开
        /// </summary>
        private void OnSessionDisconnected(object? sender, P2PSessionDisconnectedEventArgs e)
        {
            _sessions.TryRemove(e.SessionInfo.SessionId, out _);
            _sessionInfos.TryRemove(e.SessionInfo.SessionId, out _);
            
            SessionDisconnected?.Invoke(this, e);
        }

        public void Dispose()
        {
            if (!_isDisposed)
            {
                StopAsync(CancellationToken.None).Wait();
                
                // 释放共享Socket
                _sharedSocket?.Close();
                _sharedSocket?.Dispose();
                _sharedSocket = null;
                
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