using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// UDP会话类，用于管理与远程端点的通信
    /// </summary>
    public class UdpSession : IDisposable
    {
        private readonly Socket? _server;
        private readonly EndPoint _remoteEndPoint;
        private readonly string _id;
        private DateTime _lastActivityTime;
        private bool _isEncrypted;
        private bool _isDisposed;
        private DtlsHandler? _dtlsHandler;

        /// <summary>
        /// 会话ID
        /// </summary>
        public string Id => _id;

        /// <summary>
        /// 远程端点
        /// </summary>
        public EndPoint RemoteEndPoint => _remoteEndPoint;

        /// <summary>
        /// 创建时间
        /// </summary>
        public DateTime CreationTime { get; private set; }

        /// <summary>
        /// 最后活动时间
        /// </summary>
        public DateTime LastActivityTime
        {
            get => _lastActivityTime;
            set => _lastActivityTime = value;
        }

        /// <summary>
        /// 是否启用加密
        /// </summary>
        public bool IsEncrypted
        {
            get => _isEncrypted;
            set => _isEncrypted = value;
        }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="server">服务器Socket</param>
        /// <param name="remoteEndPoint">远程端点</param>
        public UdpSession(Socket? server, EndPoint remoteEndPoint)
        {
            _server = server;
            _remoteEndPoint = remoteEndPoint ?? throw new ArgumentNullException(nameof(remoteEndPoint));
            _id = Guid.NewGuid().ToString();
            CreationTime = DateTime.Now;
            _lastActivityTime = DateTime.Now;
            _isEncrypted = false;
            _isDisposed = false;
            _dtlsHandler = null;
        }
        
        public UdpSession(Socket? server, EndPoint remoteEndPoint, bool enableDtls, X509Certificate2 certificate)
        {
            _server = server;
            _remoteEndPoint = remoteEndPoint ?? throw new ArgumentNullException(nameof(remoteEndPoint));
            _id = Guid.NewGuid().ToString();
            CreationTime = DateTime.Now;
            _lastActivityTime = DateTime.Now;
            _isEncrypted = enableDtls;
            _isDisposed = false;
            
            // 如果启用加密，初始化DTLS处理器
            if (enableDtls && certificate != null)
            {
                _dtlsHandler = new DtlsHandler(certificate, true); // true表示服务器模式
            }
        }
        
        /// <summary>
        /// 设置加密处理器（用于客户端会话）
        /// </summary>
        public void SetDtlsHandler(DtlsHandler handler)
        {
            _dtlsHandler = handler;
            if (handler != null)
            {
                _isEncrypted = true;
            }
        }

        /// <summary>
        /// 发送消息到远程端点
        /// </summary>
        /// <param name="message">要发送的消息</param>
        public async Task SendMessageAsync(string message)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(UdpSession));

            if (_server == null)
                throw new InvalidOperationException("会话未关联到服务器");

            try
            {
                // 更新最后活动时间
                _lastActivityTime = DateTime.Now;

                // 将消息转换为字节数组
                byte[] data = Encoding.UTF8.GetBytes(message);
                
                // 如果启用了加密，使用DTLS处理器加密数据
                if (_isEncrypted && _dtlsHandler != null && _dtlsHandler.IsHandshakeComplete)
                {
                    data = _dtlsHandler.Encrypt(data);
                }

                // 发送数据
                await Task.Run(() =>
                {
                    _server.SendTo(data, _remoteEndPoint);
                });
            }
            catch (Exception ex)
            {
                throw new Exception($"发送消息失败: {ex.Message}", ex);
            }
        }
        
        /// <summary>
        /// 处理接收到的数据
        /// </summary>
        /// <param name="data">接收到的数据</param>
        /// <returns>处理后的数据（解密后）</returns>
        public byte[] ProcessReceivedData(byte[] data)
        {
            // 更新最后活动时间
            _lastActivityTime = DateTime.Now;
            
            // 如果启用了加密，使用DTLS处理器处理数据
            if (_isEncrypted && _dtlsHandler != null)
            {
                // 对于加密模式，检查是否是握手消息
                string potentialHandshake = Encoding.UTF8.GetString(data);
                if (potentialHandshake == "HELLO_DTLS")
                {
                    // 处理握手
                    if (_dtlsHandler != null)
                    {
                        byte[]? response = _dtlsHandler.ProcessData(data);
                        if (response != null && _server != null)
                        {
                            _server.SendTo(response, _remoteEndPoint);
                        }
                    }
                    return null;
                }
                else if (potentialHandshake.StartsWith("DTLS_ESTABLISHED"))
                {
                    // 处理握手响应
                    _dtlsHandler?.ProcessData(data);
                    return null;
                }
                else if (_dtlsHandler.IsHandshakeComplete)
                {
                    // 处理加密数据
                    return _dtlsHandler.ProcessData(data) ?? Array.Empty<byte>();
                }
                return null;
            }
            
            // 未加密模式直接返回数据
            return data;
        }

        /// <summary>
        /// 获取会话状态的描述
        /// </summary>
        public string GetStatusDescription()
        {
            return $"会话ID: {_id}, 远程端点: {_remoteEndPoint}, 创建时间: {CreationTime}, 最后活动: {_lastActivityTime}, 加密状态: {(_isEncrypted ? "已加密" : "未加密")}";
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            if (!_isDisposed)
            {
                // 重置加密处理器
                if (_dtlsHandler != null)
                {
                    _dtlsHandler.Reset();
                    _dtlsHandler = null;
                }
                
                // 不需要关闭Socket，因为Socket是由服务器管理的
                _isDisposed = true;
            }
        }
    }
}