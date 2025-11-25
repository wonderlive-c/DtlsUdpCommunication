using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using System.Threading;
using System.Text;
using System.Linq;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS会话处理器实现
    /// 负责管理所有DTLS会话和处理DTLS握手
    /// </summary>
    public class DtlsSessionHandler : ISessionHandler, IDisposable
    {
        private readonly Dictionary<string, ISession> _sessions = new Dictionary<string, ISession>();
        private readonly Dictionary<IPEndPoint, string> _endPointToSessionIdMap = new Dictionary<IPEndPoint, string>();
        private readonly object _sessionsLock = new object();
        private IUdpTransport _udpTransport;
        private bool _disposed = false;

        /// <summary>
        /// 获取所有活动会话
        /// </summary>
        public IReadOnlyDictionary<string, ISession> ActiveSessions
        {
            get
            {
                lock (_sessionsLock)
                {
                    return new Dictionary<string, ISession>(_sessions);
                }
            }
        }

        /// <summary>
        /// 会话状态变更事件
        /// </summary>
        public event EventHandler<SessionStatusChangedEventArgs> SessionStatusChanged;

        /// <summary>
        /// 会话接收到消息事件
        /// </summary>
        public event EventHandler<SessionMessageReceivedEventArgs> SessionMessageReceived;

        /// <summary>
        /// 初始化会话处理器
        /// </summary>
        /// <param name="udpTransport">UDP传输层</param>
        public async Task InitializeAsync(IUdpTransport udpTransport)
        {
            if (udpTransport == null)
            {
                throw new ArgumentNullException(nameof(udpTransport));
            }

            _udpTransport = udpTransport;
            _udpTransport.MessageReceived += OnUdpMessageReceived;
        }

        /// <summary>
        /// 创建新会话
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>创建的会话</returns>
        public async Task<ISession> CreateSessionAsync(IPEndPoint remoteEndPoint)
        {
            if (remoteEndPoint == null)
            {
                throw new ArgumentNullException(nameof(remoteEndPoint));
            }

            lock (_sessionsLock)
            {
                // 检查是否已有会话
                if (_endPointToSessionIdMap.TryGetValue(remoteEndPoint, out var existingSessionId))
                {
                    return _sessions[existingSessionId];
                }
            }

            // 创建会话ID
            var sessionId = Guid.NewGuid().ToString();
            
            // 创建DTLS会话
            // 由于没有可用的证书，我们使用一个空的DtlsHandler实现
            var dtlsHandler = new DtlsHandler(null, false);
            var session = new DtlsSession(sessionId, remoteEndPoint, _udpTransport, dtlsHandler);
            
            // 订阅会话事件
            session.StatusChanged += OnSessionStatusChanged;

            lock (_sessionsLock)
            {
                _sessions[sessionId] = session;
                _endPointToSessionIdMap[remoteEndPoint] = sessionId;
            }

            // 执行DTLS握手
            await session.HandshakeAsync();

            return session;
        }

        /// <summary>
        /// 根据会话ID获取会话
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <returns>找到的会话，如果不存在则返回null</returns>
        public ISession GetSessionById(string sessionId)
        {
            if (string.IsNullOrEmpty(sessionId))
            {
                return null;
            }

            lock (_sessionsLock)
            {
                _sessions.TryGetValue(sessionId, out var session);
                return session;
            }
        }

        /// <summary>
        /// 根据远程端点获取会话
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>找到的会话，如果不存在则返回null</returns>
        public ISession GetSessionByRemoteEndPoint(IPEndPoint remoteEndPoint)
        {
            if (remoteEndPoint == null)
            {
                return null;
            }

            lock (_sessionsLock)
            {
                if (_endPointToSessionIdMap.TryGetValue(remoteEndPoint, out var sessionId))
                {
                    return _sessions[sessionId];
                }
                return null;
            }
        }

        /// <summary>
        /// 发送消息到指定会话
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <param name="message">要发送的消息</param>
        public async Task SendMessageAsync(string sessionId, byte[] message)
        {
            var session = GetSessionById(sessionId);
            if (session == null)
            {
                throw new InvalidOperationException($"会话不存在: {sessionId}");
            }

            await session.SendAsync(message);
        }

        /// <summary>
        /// 断开会话连接
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        public async Task DisconnectSessionAsync(string sessionId)
        {
            var session = GetSessionById(sessionId);
            if (session == null)
            {
                return; // 会话不存在，直接返回
            }

            await RemoveSessionAsync(session);
        }

        /// <summary>
        /// 处理接收到的UDP数据
        /// </summary>
        /// <param name="remoteEndPoint">发送方端点</param>
        /// <param name="data">接收到的数据</param>
        public async Task ProcessReceivedDataAsync(IPEndPoint remoteEndPoint, byte[] data)
        {
            await HandleMessageReceivedAsync(remoteEndPoint, data);
        }



        /// <summary>
        /// 创建被动会话（用于响应传入的DTLS握手请求）
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>创建的会话</returns>
        private async Task<ISession> CreatePassiveSessionAsync(IPEndPoint remoteEndPoint)
        {
            // 创建会话ID
            var sessionId = GenerateTempSessionId(remoteEndPoint);
            
            lock (_sessionsLock)
            {
                // 再次检查是否已有会话
                if (_endPointToSessionIdMap.ContainsKey(remoteEndPoint))
                {
                    return _sessions[_endPointToSessionIdMap[remoteEndPoint]];
                }

                // 创建DTLS会话（被动模式）
                // 这里需要使用证书，暂时使用空证书或生成自签名证书
                var dtlsHandler = new DtlsHandler(null, true);
                var session = new DtlsSession(sessionId, remoteEndPoint, _udpTransport, dtlsHandler);
                
                // 订阅会话事件
                session.StatusChanged += OnSessionStatusChanged;

                _sessions[sessionId] = session;
                _endPointToSessionIdMap[remoteEndPoint] = sessionId;

                return session;
            }
        }

        /// <summary>
        /// 生成临时会话ID
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>临时会话ID</returns>
        private string GenerateTempSessionId(IPEndPoint remoteEndPoint)
        {
            return $"passive_{remoteEndPoint.Address}_{remoteEndPoint.Port}_{DateTime.Now.Ticks}";
        }

        /// <summary>
        /// 检查是否为DTLS消息
        /// </summary>
        /// <param name="data">数据</param>
        /// <returns>是否为DTLS消息</returns>
        private bool IsDtlsMessage(byte[] data)
        {
            // 简单检查DTLS消息特征
            if (data.Length < 1)
            {
                return false;
            }

            // DTLS记录层的内容类型
            byte contentType = data[0];
            
            // 检查是否为DTLS握手消息或警报消息
            return contentType == 0x14 || // 警报
                   contentType == 0x15 || // 握手
                   contentType == 0x16;   // 应用数据
        }

        /// <summary>
        /// 处理接收到的消息
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="data">接收到的数据</param>
        private async Task HandleMessageReceivedAsync(IPEndPoint remoteEndPoint, byte[] data)
        {
            if (remoteEndPoint == null || data == null || data.Length == 0)
            {
                return;
            }

            // 检查是否有对应的会话
            var session = GetSessionByRemoteEndPoint(remoteEndPoint);
            
            if (session == null)
            {
                // 如果是DTLS消息，创建被动会话
                if (IsDtlsMessage(data))
                {
                    session = await CreatePassiveSessionAsync(remoteEndPoint);
                }
                
                // 如果仍然没有会话，可能是未知消息，丢弃
                if (session == null)
                {
                    return;
                }
            }

            // 将会话数据传递给会话处理
            var processedData = await session.ProcessReceivedDataAsync(data);
            
            // 如果处理后有数据，触发消息接收事件
            if (processedData != null && processedData.Length > 0)
            {
                var message = Encoding.UTF8.GetString(processedData);
                SessionMessageReceived?.Invoke(this, new SessionMessageReceivedEventArgs(session.SessionId, processedData, session.RemoteEndPoint));
            }
        }

        /// <summary>
        /// 处理UDP消息接收事件
        /// </summary>
        private void OnUdpMessageReceived(object sender, UdpMessageReceivedEventArgs e)
        {
            _ = HandleMessageReceivedAsync(e.RemoteEndPoint, e.Data);
        }

        /// <summary>
        /// 处理会话状态变更事件
        /// </summary>
        private void OnSessionStatusChanged(object sender, SessionStatusChangedEventArgs e)
        {
            // 触发会话状态变更事件
            SessionStatusChanged?.Invoke(this, e);

            // 如果会话关闭，则移除会话
            if (e.NewStatus == SessionStatus.Closed || e.NewStatus == SessionStatus.Failed)
            {
                var session = sender as ISession;
                if (session != null)
                {
                    _ = RemoveSessionAsync(session);
                }
            }
        }

        /// <summary>
        /// 移除会话
        /// </summary>
        /// <param name="session">要移除的会话</param>
        private async Task RemoveSessionAsync(ISession session)
        {
            if (session == null)
            {
                return;
            }

            lock (_sessionsLock)
            {
                _sessions.Remove(session.SessionId);
                _endPointToSessionIdMap.Remove(session.RemoteEndPoint);
            }

            // 关闭会话
            if (session is IDisposable disposable)
            {
                disposable.Dispose();
            }
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            if (!_disposed)
            {
                // 取消事件订阅
                if (_udpTransport != null)
                {
                    _udpTransport.MessageReceived -= OnUdpMessageReceived;
                }

                // 关闭所有会话
                var sessionsCopy = new List<ISession>(_sessions.Values);
                foreach (var session in sessionsCopy)
                {
                    _ = RemoveSessionAsync(session);
                }

                _disposed = true;
            }
        }
    }
}