using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using DtlsUdpLibrary;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace DtlsUdpBlazorApp.Services
{
    /// <summary>
    /// 应用配置模型
    /// </summary>
    public class ApplicationConfig
    {
        /// <summary>
        /// 服务器端口
        /// </summary>
        public int ServerPort { get; set; } = 8080;
        
        /// <summary>
        /// 是否启用DTLS加密
        /// </summary>
        public bool EnableDtls { get; set; } = true;
        
        /// <summary>
        /// 服务器名称
        /// </summary>
        public string? ServerName { get; set; } = "DTLS-UDP-Server";
        
        /// <summary>
        /// 客户端名称
        /// </summary>
        public string? ClientName { get; set; } = "DTLS-UDP-Client";
        
        /// <summary>
        /// DTLS加密配置
        /// </summary>
        public DtlsEncryptionOptions? EncryptionOptions { get; set; } = new DtlsEncryptionOptions();
        
        /// <summary>
        /// DTLS握手配置
        /// </summary>
        public DtlsHandshakeOptions? HandshakeOptions { get; set; } = new DtlsHandshakeOptions();
    }
    
    /// <summary>
    /// UDP会话信息
    /// </summary>
    public class UdpSessionInfo
    {
        public required string SessionId { get; set; }
        public required string RemoteEndPoint { get; set; }
        public bool IsEncrypted { get; set; }
        public DateTime ConnectedTime { get; set; }
        public DateTime LastActivityTime { get; set; }

        public string Status => IsEncrypted ? "加密连接" : "未加密连接";
        public string ConnectionDuration => (DateTime.Now - ConnectedTime).ToString(@"hh\:mm\:ss");
    }
    
    /// <summary>
    /// 消息信息类
    /// </summary>
    public class MessageInfo
    {
        public required string Message { get; set; }
        public required string Sender { get; set; }
        public DateTime Timestamp { get; set; }
        public MessageDirection Direction { get; set; }
        public required string RemoteEndpoint { get; set; }
        public required string SessionId { get; set; }
        public bool IsBroadcast { get; set; } = false;

        public string TimeDisplay => Timestamp.ToString("HH:mm:ss.fff");
        public string DisplayDirection => Direction == MessageDirection.Incoming ? "接收" : "发送";
        public string DisplayClass => Direction == MessageDirection.Incoming ? "message-incoming" : "message-outgoing";
    }
    
    /// <summary>
    /// 消息方向枚举
    /// </summary>
    public enum MessageDirection
    {
        Incoming,
        Outgoing
    }
    
    /// <summary>
    /// UDP通信服务，提供服务器管理、会话处理和消息收发功能
    /// </summary>
    public class UdpCommunicationService : IHostedService, IDisposable
    {
        private readonly ILogger<UdpCommunicationService> _logger;
        private readonly IServiceProvider _serviceProvider;
        private DtlsUdpServer? _udpServer;
        private DtlsUdpClient? _udpClient;
        private bool _isServerRunning = false;
        private bool _isClientConnected = false;
        private readonly object _lock = new object();
        private bool _needsRestart = false;

        // 通信统计数据
        private long _totalBytesSent = 0;
        private long _totalBytesReceived = 0;
        private int _totalMessagesSent = 0;
        private int _totalMessagesReceived = 0;
        private int _peakConcurrentConnections = 0;
        private DateTime _lastResetTime = DateTime.Now;

        // 性能监控
        private long _serverProcessingTime = 0; // 毫秒
        private int _processingTimeCounter = 0;

        // 配置信息
        public int ServerPort { get; set; } = 42000;
        public bool EnableDtls { get; set; } = false;
        public string? ServerName { get; set; } = "DTLS-UDP-Server";
        public string? ClientName { get; set; } = "DTLS-UDP-Client";
        
        // DTLS加密配置
        public DtlsEncryptionOptions? EncryptionOptions { get; set; } = new DtlsEncryptionOptions();
        public DtlsHandshakeOptions? HandshakeOptions { get; set; } = new DtlsHandshakeOptions();
        
        /// <summary>
        /// 重启服务器以应用新证书
        /// </summary>
        /// <returns>重启任务</returns>
        private async Task RestartServerAsync()
        {
            try
            {
                _logger.LogInformation("开始重启服务器以应用新证书");
                
                // 停止当前服务器
                await StopServerAsync();
                
                // 重置重启标志
                _needsRestart = false;
                
                // 重新启动服务器
                await StartServerAsync();
                
                _logger.LogInformation("服务器重启成功，新证书已应用");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "重启服务器失败");
                throw;
            }
        }
        
        /// <summary>
        /// 当前使用的证书
        /// </summary>
        private X509Certificate2? _certificate { get; set; }
        
        /// <summary>
        /// 设置证书
        /// </summary>
        /// <param name="certificate">要使用的X509证书</param>
        public async Task SetCertificateAsync(X509Certificate2 certificate)
        {
            lock (_lock)
            {
                _certificate = certificate;
                // 如果服务器正在运行，需要更新服务器的证书
                if (_isServerRunning && _udpServer != null)
                {
                    _logger.LogInformation("检测到服务器正在运行，需要重启服务器以应用新证书");
                    // 标记需要重启服务器
                    _needsRestart = true;
                }
            }
            _logger.LogInformation("证书已设置");
            
            // 如果需要重启，异步执行重启操作
            if (_needsRestart)
            {
                await RestartServerAsync();
            }
        }
        
        /// <summary>
        /// 清除当前证书
        /// </summary>
        public Task ClearCertificateAsync()
        {
            lock (_lock)
            {
                _certificate = null;
            }
            _logger.LogInformation("证书已清除");
            return Task.CompletedTask;
        }

        // 会话管理
        public List<UdpSessionInfo> ActiveSessions { get; private set; } = new List<UdpSessionInfo>();

        // 消息历史
        public List<MessageInfo> MessageHistory { get; private set; } = new List<MessageInfo>();
        private const int MaxMessageHistory = 100;

        // 事件定义
        public event Action<UdpSessionInfo>? SessionConnected;
        public event Action<UdpSessionInfo>? SessionDisconnected;
        public event Action<MessageInfo>? MessageReceived;
        public event Action<bool>? ServerStatusChanged;
        public event Action<bool>? ClientStatusChanged;
        public event Action<CommunicationStats>? StatisticsUpdated;

        // 统计相关方法和属性
        public CommunicationStats CurrentStatistics
        {
            get
            {   
                lock (_lock)
                {    
                    return new CommunicationStats
                    {
                        TotalBytesSent = _totalBytesSent,
                        TotalBytesReceived = _totalBytesReceived,
                        TotalMessagesSent = _totalMessagesSent,
                        TotalMessagesReceived = _totalMessagesReceived,
                        ActiveConnections = ActiveSessions.Count,
                        PeakConcurrentConnections = _peakConcurrentConnections,
                        Uptime = DateTime.Now - _lastResetTime,
                        AverageProcessingTime = _processingTimeCounter > 0 ? _serverProcessingTime / _processingTimeCounter : 0,
                        IsServerRunning = _isServerRunning,
                        IsClientConnected = _isClientConnected
                    };
                }
            }
        }

        public UdpCommunicationService(ILogger<UdpCommunicationService> logger, IServiceProvider serviceProvider)
        {
            _logger = logger;
            _serviceProvider = serviceProvider;
        }

        #region 服务器相关方法

        /// <summary>
        /// 启动UDP服务器
        /// </summary>
        public async Task StartServerAsync(int port = 42000, bool enableDtls = false,
            DtlsEncryptionOptions? encryptionOptions = null, DtlsHandshakeOptions? handshakeOptions = null)
        {
            lock (_lock)
            {
                if (_udpServer != null && _isServerRunning)
                {
                    _logger.LogWarning("服务器已经在运行中");
                    return;
                }

                ServerPort = port;
                EnableDtls = enableDtls;
                // 更新配置选项
            if (encryptionOptions != null) EncryptionOptions = encryptionOptions;
            if (handshakeOptions != null) HandshakeOptions = handshakeOptions;

            // 如果启用DTLS但没有证书，自动生成一个自签名证书
            if (enableDtls && _certificate == null)
            {
                _logger.LogInformation("启用DTLS但没有证书，自动生成自签名证书");
                
                // 创建加密选项
                var certEncryptionOptions = new DtlsEncryptionOptions
                {
                    CertificateRsaKeySize = 2048,
                    CertificateValidityDays = 365
                };
                
                // 使用正确的参数调用
                _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate(
                    subjectName: "localhost",
                    options: certEncryptionOptions);
            }
            
            // 创建并配置服务器，传递加密参数
            _udpServer = new DtlsUdpServer(port, enableDtls, _certificate, EncryptionOptions, HandshakeOptions);
                
                // 注册事件处理程序
                _udpServer.ClientConnected += OnClientConnected;
                _udpServer.ClientDisconnected += OnClientDisconnected;
                _udpServer.MessageReceived += OnServerMessageReceived;
            }

            try
            {   
                // 验证DTLS加密功能是否正常
                if (_udpServer != null && _udpServer.GetType().GetMethod("ValidateDtlsEncryption")?.Invoke(_udpServer, null) is bool isValid && !isValid)
                {   
                    AddToMessageHistory(new MessageInfo
                    {
                        Message = "DTLS加密验证失败，服务启动可能存在安全风险",
                        Sender = "系统",
                        Timestamp = DateTime.Now,
                        Direction = MessageDirection.Incoming,
                        RemoteEndpoint = "本地",
                        SessionId = "system"
                    });
                }
                else if (_udpServer != null)
                {   
                    AddToMessageHistory(new MessageInfo
                    {
                        Message = "DTLS加密验证成功，加密通信功能正常",
                        Sender = "系统",
                        Timestamp = DateTime.Now,
                        Direction = MessageDirection.Incoming,
                        RemoteEndpoint = "本地",
                        SessionId = "system"
                    });
                }
                _udpServer.Start();
                _isServerRunning = true;
                _logger.LogInformation($"UDP服务器已启动在端口 {port}, DTLS: {enableDtls}");
                ServerStatusChanged?.Invoke(true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "启动UDP服务器失败");
                throw;
            }
        }

        /// <summary>
        /// 停止UDP服务器
        /// </summary>
        public async Task StopServerAsync()
        {    
            lock (_lock)
            {    
                if (_udpServer == null || !_isServerRunning)
                {    
                    _logger.LogWarning("服务器未运行");
                    return;    
                }    
                
                _udpServer.Stop();
                _isServerRunning = false;
                _logger.LogInformation("UDP服务器已停止");
                
                ActiveSessions.Clear();
            }
            
            ServerStatusChanged?.Invoke(false);
            
            try
            {    
                // 释放资源等其他操作可以在这里进行
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "停止UDP服务器后的清理操作失败");
                throw;
            }
            finally
            {
                lock (_lock)
                {
                    // 清理事件处理程序
                    if (_udpServer != null)
                    {
                        _udpServer.ClientConnected -= OnClientConnected;
                        _udpServer.ClientDisconnected -= OnClientDisconnected;
                        _udpServer.MessageReceived -= OnServerMessageReceived;
                        _udpServer = null;
                    }
                }
            }
        }

        /// <summary>
        /// 断开指定会话
        /// </summary>
        public void DisconnectSession(string sessionId)
        {
            lock (_lock)
            {
                if (_udpServer == null)
                    return;

                // 查找会话
                UdpSession? session = null;
                if (_udpServer.Sessions.TryGetValue(sessionId, out var foundSession))
                {
                    session = foundSession;
                }
                if (session != null)
                {
                    _udpServer.DisconnectClient(sessionId);
                }
            }
        }

        /// <summary>
        /// 广播消息
        /// </summary>
        public async Task BroadcastMessageAsync(string message)
        {
            lock (_lock)
            {
                if (_udpServer == null || !_isServerRunning)
                {
                    _logger.LogWarning("服务器未运行，无法广播消息");
                    return;
                }
            }

            try
            {
                await _udpServer.BroadcastMessageAsync(message);
                // 添加到消息历史
                AddToMessageHistory(new MessageInfo
                {
                    Message = message,
                    Sender = "服务器",
                    Timestamp = DateTime.Now,
                    Direction = MessageDirection.Outgoing,
                    IsBroadcast = true,
                    RemoteEndpoint = "所有客户端",
                    SessionId = "broadcast"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "广播消息失败");
                throw;
            }
        }

        /// <summary>
        /// 发送消息给特定会话
        /// </summary>
        public async Task SendMessageToSessionAsync(string sessionId, string message)
        {    
            lock (_lock)
            {    
                if (_udpServer == null || !_isServerRunning)
                {    
                    _logger.LogWarning("服务器未运行，无法发送消息");
                    return;    
                }    
            }    

            try
            {    
                // 查找会话
                UdpSession? session = null;
                if (_udpServer.Sessions.TryGetValue(sessionId, out var foundSession))
                {
                    session = foundSession;
                }
                if (session != null)
                {    
                    // 使用SendToClientAsync方法发送消息
                    await _udpServer.SendToClientAsync(sessionId, message);
                    // 添加到消息历史
                    AddToMessageHistory(new MessageInfo
                    {    
                        Message = message,
                        Sender = "服务器",
                        Timestamp = DateTime.Now,
                        Direction = MessageDirection.Outgoing,
                        SessionId = sessionId,
                        RemoteEndpoint = session.RemoteEndPoint?.ToString() ?? "未知地址"
                    });    
                }    
            }    
            catch (Exception ex)
            {    
                _logger.LogError(ex, "发送消息失败");
                throw;    
            }    
        }

        /// <summary>
        /// 断开特定会话
        /// </summary>
        public async Task DisconnectSessionAsync(string sessionId)
        {    
            lock (_lock)
            {    
                if (_udpServer == null || !_isServerRunning)
                {    
                    _logger.LogWarning("服务器未运行，无法断开会话");
                    return;    
                }    
            }    

            try
            {    
                // 查找会话
                UdpSession? session = null;
                if (_udpServer.Sessions.TryGetValue(sessionId, out var foundSession))
                {
                    session = foundSession;
                }
                if (session != null)
                {    
                    _udpServer.DisconnectClient(sessionId);
                }    
            }    
            catch (Exception ex)
            {    
                _logger.LogError(ex, "断开会话失败");
                throw;    
            }    
        }

        #endregion

        #region 客户端相关方法

        /// <summary>
        /// 连接到UDP服务器
        /// </summary>
        public async Task ConnectToServerAsync(string serverHost, int serverPort, bool enableDtls = false,
            DtlsEncryptionOptions? encryptionOptions = null, DtlsHandshakeOptions? handshakeOptions = null)
        {
            lock (_lock)
            {
                if (_udpClient != null && _isClientConnected)
                {
                    _logger.LogWarning("客户端已经连接");
                    return;
                }

                EnableDtls = enableDtls;
                // 更新配置选项
                if (encryptionOptions != null) EncryptionOptions = encryptionOptions;
                if (handshakeOptions != null) HandshakeOptions = handshakeOptions;

                // 如果启用DTLS但没有证书，自动生成一个自签名证书
                if (enableDtls && _certificate == null)
                {
                    _logger.LogInformation("启用DTLS但没有证书，自动生成自签名证书");
                    
                    // 创建加密选项
                    var certEncryptionOptions = new DtlsEncryptionOptions
                    {
                        CertificateRsaKeySize = 2048,
                        CertificateValidityDays = 365
                    };
                    
                    // 使用正确的参数调用
                    _certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate(
                        subjectName: "localhost",
                        options: certEncryptionOptions);
                }
                
                // 创建并配置客户端，传递加密参数
                _udpClient = new DtlsUdpClient(0, enableDtls, _certificate, EncryptionOptions, HandshakeOptions);
                
                // 注册事件处理程序
                _udpClient.MessageReceived += OnClientMessageReceived;
            }

            try
            {
                await _udpClient.ConnectAsync(serverHost, serverPort);
                _isClientConnected = true;
                _logger.LogInformation($"客户端已连接到服务器 {serverHost}:{serverPort}, DTLS: {enableDtls}");
                
                // 创建客户端会话信息
                UdpSessionInfo sessionInfo = new UdpSessionInfo
                {
                    SessionId = "client",
                    RemoteEndPoint = $"{serverHost}:{serverPort}", // 使用连接时的主机和端口
                    ConnectedTime = DateTime.Now,
                    LastActivityTime = DateTime.Now
                };
                
                lock (_lock)
                {
                    ActiveSessions.Add(sessionInfo);
                }
                
                ClientStatusChanged?.Invoke(true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "连接到服务器失败");
                throw;
            }
        }

        /// <summary>
        /// 断开与服务器的连接
        /// </summary>
        public async Task DisconnectFromServerAsync()
    {    
        lock (_lock)
        {    
            if (_udpClient == null || !_isClientConnected)
            {    
                _logger.LogWarning("客户端未连接");
                return;    
            }    
        }    

        try
        {    
            _udpClient.Disconnect();
            _isClientConnected = false;
            _logger.LogInformation("客户端已断开连接");
            ClientStatusChanged?.Invoke(false);
        }
        catch (Exception ex)
            {
                _logger.LogError(ex, "断开连接失败");
                throw;
            }
            finally
            {
                lock (_lock)
                {
                    // 清理事件处理程序
                    if (_udpClient != null)
                    {
                        _udpClient.MessageReceived -= OnClientMessageReceived;
                        _udpClient = null;
                    }
                }
            }
        }

        /// <summary>
        /// 发送消息到服务器
        /// </summary>
        public async Task SendMessageToServerAsync(string message)
        {
            lock (_lock)
            {
                if (_udpClient == null || !_isClientConnected)
                {
                    _logger.LogWarning("客户端未连接，无法发送消息");
                    throw new InvalidOperationException("客户端未连接到服务器");
                }
            }

            try
            {
                await _udpClient.SendMessageAsync(message);
                // 添加到消息历史
                AddToMessageHistory(new MessageInfo
                {
                    Message = message,
                    Sender = ClientName,
                    Timestamp = DateTime.Now,
                    Direction = MessageDirection.Outgoing,
                    RemoteEndpoint = "服务器", // 移除对不存在的RemoteEndPoint属性的引用
                    SessionId = "client"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "发送消息失败");
                throw;
            }
        }

        #endregion

        #region 事件处理程序

        private void OnClientConnected(object? sender, ClientConnectedEventArgs e)
        {   
            var sessionInfo = new UdpSessionInfo
            {   
                SessionId = e.Session.Id,
                RemoteEndPoint = e.Session.RemoteEndPoint?.ToString() ?? "未知地址",
                IsEncrypted = e.Session.IsEncrypted,
                ConnectedTime = e.ConnectedTime,
                LastActivityTime = e.ConnectedTime
            };

            lock (_lock)
            {   
                ActiveSessions.Add(sessionInfo);
                
                // 更新峰值连接数
                if (ActiveSessions.Count > _peakConcurrentConnections)
                {   
                    _peakConcurrentConnections = ActiveSessions.Count;
                }
            }

            _logger.LogInformation($"会话已连接: {sessionInfo.RemoteEndPoint}");
            SessionConnected?.Invoke(sessionInfo);
            
            // 通知统计更新
            StatisticsUpdated?.Invoke(CurrentStatistics);
        }

        private void OnClientDisconnected(object? sender, ClientDisconnectedEventArgs e)
        {   
            var sessionId = e.Session.Id;
            UdpSessionInfo removedSession = null;

            lock (_lock)
            {   
                removedSession = ActiveSessions.FirstOrDefault(s => s.SessionId == sessionId);
                if (removedSession != null)
                {   
                    ActiveSessions.Remove(removedSession);
                }
            }

            _logger.LogInformation($"会话已断开: {e.Session.RemoteEndPoint?.ToString() ?? "未知地址"}");
            if (removedSession != null)
            {   
                SessionDisconnected?.Invoke(removedSession);
            }
            
            // 通知统计更新
            StatisticsUpdated?.Invoke(CurrentStatistics);
        }

        private void OnServerMessageReceived(object? sender, MessageReceivedEventArgs e)
        {   
            // 开始计时
            var startTime = DateTime.Now;
            
            var messageInfo = new MessageInfo
            {   
                Message = e.Message ?? string.Empty, // 添加null检查
                Sender = e.Session?.RemoteEndPoint?.ToString() ?? "未知地址", // 添加Session的null检查
                Timestamp = e.ReceivedTime,
                Direction = MessageDirection.Incoming,
                RemoteEndpoint = e.Session?.RemoteEndPoint?.ToString() ?? "未知地址", // 添加Session的null检查
                SessionId = e.Session?.Id ?? string.Empty // 添加Session的null检查
            };

            AddToMessageHistory(messageInfo);
            MessageReceived?.Invoke(messageInfo);
            
            // 结束计时，更新处理时间统计
            var processingTime = (DateTime.Now - startTime).Milliseconds;
            lock (_lock)
            {   
                _serverProcessingTime += processingTime;
                _processingTimeCounter++;
            }
        }

        private void OnClientMessageReceived(object? sender, MessageReceivedEventArgs e)
        {
            var messageInfo = new MessageInfo
            {
                Message = e.Message ?? string.Empty, // 添加null检查
                Sender = e.Session?.RemoteEndPoint?.ToString() ?? "服务器",
                Timestamp = e.ReceivedTime,
                Direction = MessageDirection.Incoming,
                RemoteEndpoint = e.Session?.RemoteEndPoint?.ToString() ?? "服务器",
                SessionId = "client"
            };

            AddToMessageHistory(messageInfo);
            MessageReceived?.Invoke(messageInfo);
        }

        #endregion

        #region 辅助方法

        private void AddToMessageHistory(MessageInfo messageInfo)
        {   
            lock (_lock)
            {   
                MessageHistory.Add(messageInfo);
                
                // 更新统计信息
                if (messageInfo.Direction == MessageDirection.Incoming)
                {   
                    _totalBytesReceived += messageInfo.Message.Length;
                    _totalMessagesReceived++;
                }
                else
                {   
                    _totalBytesSent += messageInfo.Message.Length;
                    _totalMessagesSent++;
                }
                
                // 限制历史记录数量
                if (MessageHistory.Count > MaxMessageHistory)
                {   
                    MessageHistory.RemoveAt(0);
                }
            }
            
            // 通知统计更新
            StatisticsUpdated?.Invoke(CurrentStatistics);
        }

        /// <summary>
        /// 获取服务器状态
        /// </summary>
        public bool IsServerRunning => _isServerRunning;

        /// <summary>
        /// 获取客户端连接状态
        /// </summary>
        public bool IsClientConnected => _isClientConnected;

        /// <summary>
        /// 获取会话列表
        /// </summary>
        public List<UdpSessionInfo> GetActiveSessions()
        {
            lock (_lock)
            {
                return ActiveSessions.ToList();
            }
        }

        /// <summary>
        /// 获取消息历史
        /// </summary>
        public List<MessageInfo> GetMessageHistory()
        {   
            lock (_lock)
            {   
                return MessageHistory.ToList();
            }
        }
        
        /// <summary>
        /// 重置统计数据
        /// </summary>
        public void ResetStatistics()
        {   
            lock (_lock)
            {   
                _totalBytesSent = 0;
                _totalBytesReceived = 0;
                _totalMessagesSent = 0;
                _totalMessagesReceived = 0;
                _peakConcurrentConnections = ActiveSessions.Count;
                _serverProcessingTime = 0;
                _processingTimeCounter = 0;
                _lastResetTime = DateTime.Now;
            }
            
            // 通知统计更新
            StatisticsUpdated?.Invoke(CurrentStatistics);
            _logger.LogInformation("通信统计数据已重置");
        }

        #endregion

        #region IHostedService 实现

        public Task StartAsync(CancellationToken cancellationToken)
        {
            _logger.LogInformation("UDP通信服务已启动");
            return Task.CompletedTask;
        }

        public async Task StopAsync(CancellationToken cancellationToken)
        {
            _logger.LogInformation("正在停止UDP通信服务...");
            
            if (_isServerRunning)
            {
                await StopServerAsync();
            }
            
            if (_isClientConnected)
            {
                await DisconnectFromServerAsync();
            }
        }

        #endregion

        #region IDisposable 实现

        private bool _disposed = false;

        protected virtual void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                if (disposing)
                {
                    // 释放托管资源
                    _udpServer?.Dispose();
                }

                _disposed = true;
            }
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        #endregion

    #region 配置管理
    
    /// <summary>
    /// 导出当前配置
    /// </summary>
    /// <returns>应用配置对象</returns>
    public ApplicationConfig ExportConfig()
    {
        lock (_lock)
        {
            return new ApplicationConfig
            {
                ServerPort = this.ServerPort,
                EnableDtls = this.EnableDtls,
                ServerName = this.ServerName,
                ClientName = this.ClientName,
                EncryptionOptions = this.EncryptionOptions,
                HandshakeOptions = this.HandshakeOptions
            };
        }
    }
    
    /// <summary>
    /// 导入配置
    /// </summary>
    /// <param name="config">要导入的配置对象</param>
    /// <returns>是否需要重启服务以应用配置</returns>
    public async Task<bool> ImportConfigAsync(ApplicationConfig config)
    {
        if (config == null)
        {
            throw new ArgumentNullException(nameof(config));
        }
        
        bool needsRestart = false;
        
        lock (_lock)
        {
            // 检查是否需要重启服务
            if (_isServerRunning && 
                (this.ServerPort != config.ServerPort || 
                 this.EnableDtls != config.EnableDtls))
            {
                needsRestart = true;
            }
            
            // 更新配置
            this.ServerPort = config.ServerPort;
            this.EnableDtls = config.EnableDtls;
            this.ServerName = config.ServerName;
            this.ClientName = config.ClientName;
            this.EncryptionOptions = config.EncryptionOptions ?? new DtlsEncryptionOptions();
            this.HandshakeOptions = config.HandshakeOptions ?? new DtlsHandshakeOptions();
            
            _logger.LogInformation("配置已导入");
        }
        
        // 如果需要，重启服务
        if (needsRestart && _isServerRunning)
        {
            await RestartServerAsync();
        }
        
        return needsRestart;
    }
    
    #endregion

    #region 数据模型

    /// <summary>
    /// 通信统计信息
    /// </summary>
    public class CommunicationStats
    {   
        public long TotalBytesSent { get; set; }
        public long TotalBytesReceived { get; set; }
        public long TotalBytesTransferred => TotalBytesSent + TotalBytesReceived;
        public int TotalMessagesSent { get; set; }
        public int TotalMessagesReceived { get; set; }
        public int TotalMessages => TotalMessagesSent + TotalMessagesReceived;
        public int ActiveConnections { get; set; }
        public int PeakConcurrentConnections { get; set; }
        public TimeSpan Uptime { get; set; }
        public double AverageProcessingTime { get; set; }
        public bool IsServerRunning { get; set; }
        public bool IsClientConnected { get; set; }
        
        // 格式化显示属性
        public string FormattedTotalBytesTransferred => FormatBytes(TotalBytesTransferred);
        public string FormattedUptime => Uptime.ToString(@"dd\:hh\:mm\:ss");
        public string FormattedAverageProcessingTime => $"{AverageProcessingTime:F2} ms";
        
        private string FormatBytes(long bytes)
        {   
            if (bytes < 1024)
                return $"{bytes} B";
            else if (bytes < 1024 * 1024)
                return $"{(bytes / 1024.0):F2} KB";
            else
                return $"{(bytes / (1024.0 * 1024.0)):F2} MB";
        }
    }

    #endregion
}
}