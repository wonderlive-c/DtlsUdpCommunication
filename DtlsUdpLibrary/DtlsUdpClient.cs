using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS UDP客户端类
    /// </summary>
    public class DtlsUdpClient : IDisposable
    {
        private readonly int _localPort;
        private Socket? _socket;
        private EndPoint? _remoteEndPoint;
        private readonly bool _enableDtls;
        private readonly X509Certificate2? _certificate;
        private DtlsHandler? _dtlsHandler;
        private bool _isConnected;
        private byte[] _buffer = new byte[65536];
        private bool _isDisposed;

        // 事件定义
        public event EventHandler<MessageReceivedEventArgs>? MessageReceived;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="localPort">本地端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（如果不提供，将自动生成）</param>
        public DtlsUdpClient(int localPort = 0, bool enableDtls = false, X509Certificate2? certificate = null)
            : this(localPort, enableDtls, certificate, null, null)
        {}

        /// <summary>
        /// 构造函数（支持加密参数配置）
        /// </summary>
        /// <param name="localPort">本地端口</param>
        /// <param name="enableDtls">是否启用DTLS加密</param>
        /// <param name="certificate">证书（如果不提供，将自动生成）</param>
        /// <param name="encryptionOptions">加密参数配置</param>
        /// <param name="handshakeOptions">握手参数配置</param>
        public DtlsUdpClient(int localPort = 0, bool enableDtls = false, X509Certificate2? certificate = null,
            DtlsEncryptionOptions? encryptionOptions = null, DtlsHandshakeOptions? handshakeOptions = null)
        {
            _localPort = localPort;
            _enableDtls = enableDtls;
            _isConnected = false;
            _isDisposed = false;
            
            // 如果启用DTLS但没有提供证书，则生成自签名证书
            if (_enableDtls)
            {
                _certificate = certificate ?? DtlsCryptoHelper.GenerateSelfSignedCertificate($"DtlsUdpClient_{localPort}", encryptionOptions);
                _dtlsHandler = new DtlsHandler(_certificate, false, handshakeOptions, encryptionOptions);
            }
        }

        /// <summary>
        /// 连接到服务器
        /// </summary>
        /// <param name="remoteHost">远程主机</param>
        /// <param name="remotePort">远程端口</param>
        public async Task ConnectAsync(string remoteHost, int remotePort)
        {
            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DtlsUdpClient));

            try
            {
                // 创建UDP套接字
                _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                
                // 绑定到本地端口
                if (_localPort > 0)
                {
                    _socket.Bind(new IPEndPoint(IPAddress.Any, _localPort));
                }
                else
                {
                    _socket.Bind(new IPEndPoint(IPAddress.Any, 0));
                }

                // 设置远程端点
                _remoteEndPoint = new IPEndPoint(Dns.GetHostAddresses(remoteHost)[0], remotePort);
                
                // 开始接收数据
                StartReceive();
                
                // 如果启用了DTLS，发起握手
                if (_enableDtls)
                {
                    await StartDtlsHandshake();
                }
                
                _isConnected = true;
                Console.WriteLine($"客户端已连接到 {remoteHost}:{remotePort}");
            }
            catch (Exception ex)
            {
                throw new Exception($"连接失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 开始DTLS握手
        /// </summary>
        private async Task StartDtlsHandshake()
        {
            try
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 客户端开始DTLS握手过程");
                if (_dtlsHandler != null)
                {
                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 使用DTLS协议版本: {_dtlsHandler.ProtocolVersion}");
                }
                
                // 发送握手请求
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 准备发送HELLO_DTLS握手请求");
                byte[] handshakeData = Encoding.UTF8.GetBytes("HELLO_DTLS");
                await SendDataAsync(handshakeData);
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS握手请求已发送，等待服务器响应");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS握手过程异常: {ex.Message}");
                throw new Exception($"DTLS握手失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送消息
        /// </summary>
        /// <param name="message">要发送的消息</param>
        public async Task SendMessageAsync(string message)
        {
            if (!_isConnected)
                throw new InvalidOperationException("客户端未连接");

            if (_isDisposed)
                throw new ObjectDisposedException(nameof(DtlsUdpClient));

            try
            {
                byte[] data = Encoding.UTF8.GetBytes(message);
                
                // 如果启用了DTLS且握手已完成，加密数据
                if (_enableDtls && _dtlsHandler != null && _dtlsHandler.IsHandshakeComplete)
                {
                    data = _dtlsHandler.Encrypt(data);
                }
                
                await SendDataAsync(data);
            }
            catch (Exception ex)
            {
                throw new Exception($"发送消息失败: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// 发送原始数据
        /// </summary>
        /// <param name="data">要发送的数据</param>
        private async Task SendDataAsync(byte[] data)
        {
            await Task.Run(() =>
            {
                _socket.SendTo(data, _remoteEndPoint);
            });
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
            if (_isDisposed || !_isConnected)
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
                if (!_isDisposed)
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
            if (_enableDtls && _dtlsHandler != null)
            {
                // 使用DTLS处理器处理数据
                byte[] processedData = _dtlsHandler.ProcessData(data);
                
                if (_dtlsHandler.IsHandshakeComplete && processedData != null)
                {
                    // 握手已完成，处理消息
                    string message = Encoding.UTF8.GetString(processedData);
                    OnMessageReceived(message, sender);
                }
            }
            else
            {
                // 不使用DTLS，直接处理
                string message = Encoding.UTF8.GetString(data);
                OnMessageReceived(message, sender);
            }
        }

        /// <summary>
        /// 触发消息接收事件
        /// </summary>
        private void OnMessageReceived(string message, EndPoint sender)
        {
            MessageReceived?.Invoke(this, new MessageReceivedEventArgs(message, sender.ToString()));
        }
        
        /// <summary>
        /// 处理接收到的消息（供消息处理器调用）
        /// </summary>
        /// <param name="sender">发送者端点</param>
        /// <param name="message">消息内容</param>
        public void HandleMessage(EndPoint sender, string message)
        {
            // 直接触发消息接收事件
            OnMessageReceived(message, sender);
        }

        /// <summary>
        /// 断开连接
        /// </summary>
        public void Disconnect()
        {
            if (!_isConnected || _isDisposed)
                return;

            _isConnected = false;
            
            if (_socket != null)
            {
                _socket.Close();
                _socket = null;
            }
            
            if (_dtlsHandler != null)
            {
                _dtlsHandler.Reset();
            }
            
            Console.WriteLine("客户端已断开连接");
        }

        /// <summary>
        /// 释放资源
        /// </summary>
        public void Dispose()
        {
            if (!_isDisposed)
            {
                Disconnect();
                _isDisposed = true;
            }
        }

        /// <summary>
        /// 检查是否已连接
        /// </summary>
        public bool IsConnected => _isConnected;

        /// <summary>
        /// 是否启用DTLS
        /// </summary>
        public bool IsDtlsEnabled => _enableDtls;

        /// <summary>
        /// DTLS握手是否已完成
        /// </summary>
        public bool IsHandshakeComplete => _enableDtls && _dtlsHandler != null && _dtlsHandler.IsHandshakeComplete;
    }
}