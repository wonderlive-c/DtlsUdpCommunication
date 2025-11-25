using System;
using System.Net;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS会话实现类
    /// </summary>
    public class DtlsSession : ISession, IDisposable
    {
        private readonly string _sessionId;
        private readonly IPEndPoint _remoteEndPoint;
        private readonly IUdpTransport _udpTransport;
        private readonly DtlsHandler _dtlsHandler;
        private SessionStatus _status = SessionStatus.Initialized;
        private bool _disposed = false;
        private readonly object _statusLock = new object();
        private readonly DateTime _creationTime;
        private DateTime _lastActivityTime;

        /// <summary>
        /// 获取会话ID
        /// </summary>
        public string SessionId => _sessionId;

        /// <summary>
        /// 获取远程端点
        /// </summary>
        public IPEndPoint RemoteEndPoint => _remoteEndPoint;

        /// <summary>
        /// 获取当前会话状态
        /// </summary>
        public SessionStatus Status
        {
            get => _status;
            private set
            {
                lock (_statusLock)
                {
                    if (_status != value)
                    {
                        var oldStatus = _status;
                        _status = value;
                        // 触发状态变更事件
                        StatusChanged?.Invoke(this, new SessionStatusChangedEventArgs(
                            _sessionId, 
                            value, 
                            oldStatus, 
                            $"会话状态从 {oldStatus} 变为 {value}"));
                    }
                }
            }
        }

        /// <summary>
        /// 获取会话创建时间
        /// </summary>
        public DateTime CreationTime => _creationTime;

        /// <summary>
        /// 获取最后活动时间
        /// </summary>
        public DateTime LastActivityTime => _lastActivityTime;

        /// <summary>
        /// 会话状态变更事件
        /// </summary>
        public event EventHandler<SessionStatusChangedEventArgs> StatusChanged;

        /// <summary>
        /// 消息接收事件
        /// </summary>
        public event EventHandler<SessionMessageReceivedEventArgs> MessageReceived;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="udpTransport">UDP传输层</param>
        /// <param name="dtlsHandler">DTLS处理器</param>
        public DtlsSession(string sessionId, IPEndPoint remoteEndPoint, IUdpTransport udpTransport, DtlsHandler dtlsHandler)
        {
            _sessionId = sessionId ?? throw new ArgumentNullException(nameof(sessionId));
            _remoteEndPoint = remoteEndPoint ?? throw new ArgumentNullException(nameof(remoteEndPoint));
            _udpTransport = udpTransport ?? throw new ArgumentNullException(nameof(udpTransport));
            _dtlsHandler = dtlsHandler ?? throw new ArgumentNullException(nameof(dtlsHandler));
            _creationTime = DateTime.UtcNow;
            _lastActivityTime = _creationTime;
        }

        /// <summary>
        /// 更新最后活动时间
        /// </summary>
        private void UpdateLastActivityTime()
        {
            _lastActivityTime = DateTime.UtcNow;
        }

        /// <summary>
        /// 执行DTLS握手
        /// </summary>
        /// <returns>握手操作的任务</returns>
        public async Task HandshakeAsync()
        {
            try
            {
                UpdateLastActivityTime();
                Status = SessionStatus.Handshaking;
                
                // 生成握手请求数据
                byte[] helloData = Encoding.UTF8.GetBytes("HELLO_DTLS");
                byte[] handshakeRequest = _dtlsHandler.ProcessData(helloData);
                
                // 实际发送握手请求到远程端点
                Console.WriteLine($"发送DTLS握手请求到: {_remoteEndPoint}");
                
                // 检查并确保传输已启动
                if (!_udpTransport.IsRunning)
                {
                    throw new InvalidOperationException("在进行DTLS握手前，UDP传输未启动。请确保先调用StartAsync方法启动传输。");
                }
                
                // 修正参数顺序：先指定端点，再传入数据
                await _udpTransport.SendAsync(_remoteEndPoint, handshakeRequest);
                
                // 使用基于事件的消息接收机制
                // 设置握手超时
                var timeoutTask = Task.Delay(5000); // 5秒超时
                var tcs = new TaskCompletionSource<bool>();
                
                // 定义临时处理程序
                EventHandler<UdpMessageReceivedEventArgs> tempHandler = (sender, args) =>
                {
                    if (args.RemoteEndPoint.Equals(_remoteEndPoint))
                    {
                        tcs.TrySetResult(true);
                    }
                };
                
                // 注册事件处理程序
                _udpTransport.MessageReceived += tempHandler;
                
                // 等待接收响应或超时
                bool completedBeforeTimeout = await Task.WhenAny(tcs.Task, timeoutTask) == tcs.Task;
                
                // 检查是否收到响应并且握手成功
                bool handshakeSuccess = false;
                string errorMessage = string.Empty;
                
                if (completedBeforeTimeout)
                {
                    // 检查握手是否真正完成
                    handshakeSuccess = _dtlsHandler.IsHandshakeComplete;
                    
                    if (!handshakeSuccess)
                    {
                        errorMessage = "DTLS握手未完全建立，未收到有效的握手确认";
                    }
                }
                else
                {
                    handshakeSuccess = false;
                    errorMessage = "未收到DTLS握手响应，远程端点可能未运行或网络不可达";
                }
                
                // 移除临时事件处理程序
                _udpTransport.MessageReceived -= tempHandler;
                
                if (handshakeSuccess)
                {
                    Status = SessionStatus.Connected;
                    Console.WriteLine($"DTLS握手成功: {_sessionId} 远程端点: {_remoteEndPoint}");
                }
                else
                {
                    Status = SessionStatus.Failed;
                    Console.WriteLine($"DTLS握手失败: {_sessionId} 原因: {errorMessage}");
                    throw new Exception(errorMessage);
                }
            }
            catch (Exception ex)
            {
                Status = SessionStatus.Failed;
                Console.WriteLine($"DTLS握手异常: {_sessionId} 错误: {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// 处理接收到的数据
        /// </summary>
        /// <param name="data">接收到的数据</param>
        /// <returns>解密后的数据，如果不是应用数据则返回null</returns>
        public async Task<byte[]> ProcessReceivedDataAsync(byte[] data)
        {
            try
            {
                UpdateLastActivityTime();
                
                // 如果会话状态是Initialized，需要先进行握手
                if (Status == SessionStatus.Initialized)
                {
                    // 对于接收数据的情况，我们尝试通过解密数据来完成握手
                    // 这允许被动接收方也能建立连接
                    await HandshakeAsync();
                }
                
                // 处理接收到的数据
                var decryptedData = _dtlsHandler.Decrypt(data);
                
                // 如果DTLS握手还未完成，检查解密是否成功，解密成功意味着握手完成
                if (Status == SessionStatus.Handshaking)
                {
                    if (decryptedData != null)
                    {
                        Status = SessionStatus.Connected;
                        Console.WriteLine($"DTLS握手完成: {_sessionId}");
                        return null; // 握手消息不返回给应用层
                    }
                }
                
                // 如果有解密后的数据，触发消息接收事件
                if (decryptedData != null && decryptedData.Length > 0)
                {
                    MessageReceived?.Invoke(this, new SessionMessageReceivedEventArgs(
                        _sessionId, decryptedData, _remoteEndPoint));
                }
                
                // 返回解密后的应用数据
                return decryptedData;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理接收数据异常: {_sessionId} 错误: {ex.Message}");
                // 不抛出异常，避免断开连接
                return null;
            }
        }

        /// <summary>
        /// 发送数据
        /// </summary>
        /// <param name="data">要发送的数据</param>
        /// <returns>发送操作的任务</returns>
        public async Task SendAsync(byte[] data)
        {
            // 如果会话状态是Initialized，需要先进行握手
            if (Status == SessionStatus.Initialized)
            {
                await HandshakeAsync();
            }
            
            if (Status != SessionStatus.Connected)
            {
                throw new InvalidOperationException($"会话状态不允许发送数据: {Status}");
            }

            if (data == null || data.Length == 0)
            {
                throw new ArgumentNullException(nameof(data));
            }

            try
            {
                UpdateLastActivityTime();
                
                // 加密数据
                var encryptedData = _dtlsHandler.Encrypt(data);
                
                // 通过UDP传输层发送
                await _udpTransport.SendAsync(_remoteEndPoint, encryptedData);
                Console.WriteLine($"发送数据成功: {_sessionId} 大小: {data.Length} 字节");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"发送数据异常: {_sessionId} 错误: {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// 关闭会话
        /// </summary>
        /// <returns>关闭操作的任务</returns>
        public async Task CloseAsync()
        {
            try
            {
                if (Status != SessionStatus.Closed && Status != SessionStatus.Failed)
                {
                    UpdateLastActivityTime();
                    
                    // 直接关闭会话，不再发送关闭通知
                    // 因为DtlsHandler中不存在CreateCloseNotification方法
                    
                    Status = SessionStatus.Closed;
                    Console.WriteLine($"会话已关闭: {_sessionId}");
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"关闭会话异常: {_sessionId} 错误: {ex.Message}");
                // 仍然设置为关闭状态
                Status = SessionStatus.Closed;
            }
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        /// <param name="disposing">是否正在释放托管资源</param>
        protected virtual void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                if (disposing)
                {
                    // 释放托管资源
                    CloseAsync().Wait();
                }
                
                // 释放非托管资源
                _disposed = true;
            }
        }

        /// <summary>
        /// 析构函数
        /// </summary>
        ~DtlsSession()
        {
            Dispose(false);
        }
    }
}