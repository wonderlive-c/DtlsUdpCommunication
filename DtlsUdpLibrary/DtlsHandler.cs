using System;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS协议版本枚举
    /// </summary>
    public enum DtlsProtocolVersion
    {
        /// <summary>
        /// DTLS 1.0
        /// </summary>
        DTLSv1_0,
        /// <summary>
        /// DTLS 1.2
        /// </summary>
        DTLSv1_2,
        /// <summary>
        /// DTLS 1.3
        /// </summary>
        DTLSv1_3
    }
    
    /// <summary>
    /// DTLS握手配置类
    /// </summary>
    public class DtlsHandshakeOptions
    {
        /// <summary>
        /// DTLS协议版本
        /// </summary>
        public DtlsProtocolVersion ProtocolVersion { get; set; } = DtlsProtocolVersion.DTLSv1_2;
        
        /// <summary>
        /// 是否启用会话恢复
        /// </summary>
        public bool EnableSessionResumption { get; set; } = true;
        
        /// <summary>
        /// 握手超时时间（毫秒）
        /// </summary>
        public int HandshakeTimeoutMs { get; set; } = 30000;
        
        /// <summary>
        /// 最大重试次数
        /// </summary>
        public int MaxRetries { get; set; } = 3;
    }
/// <summary>
    /// DTLS加密处理器
    /// 注意：这是一个简化实现，实际DTLS需要更复杂的握手流程
    /// </summary>
    public class DtlsHandler
    {
        private readonly X509Certificate2 _certificate;
        private readonly bool _isServer;
        private bool _isHandshakeComplete;
        private byte[]? _sharedKey;
        private byte[]? _iv;
        private readonly DtlsHandshakeOptions _handshakeOptions;
        private readonly DtlsEncryptionOptions _encryptionOptions;
        private int _retryCount = 0;

        /// <summary>
        /// 是否已建立安全连接
        /// </summary>
        public bool IsHandshakeComplete
        {
            get => _isHandshakeComplete;
            set => _isHandshakeComplete = value;
        }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="certificate">证书</param>
        /// <param name="isServer">是否为服务器模式</param>
        /// <param name="handshakeOptions">握手配置选项</param>
        /// <param name="encryptionOptions">加密配置选项</param>
        public DtlsHandler(X509Certificate2 certificate, bool isServer, 
                          DtlsHandshakeOptions handshakeOptions = null, 
                          DtlsEncryptionOptions encryptionOptions = null)
        {
            _certificate = certificate;
            _isServer = isServer;
            _isHandshakeComplete = false;
            _sharedKey = null;
            _iv = null;
            _handshakeOptions = handshakeOptions ?? new DtlsHandshakeOptions();
            _encryptionOptions = encryptionOptions ?? new DtlsEncryptionOptions();
            _retryCount = 0;
            
            // 在P2P场景中，双方都需要能够处理握手请求和响应
            // 服务器模式处理HELLO_DTLS请求，客户端模式处理DTLS_ESTABLISHED响应
        }
        
        /// <summary>
        /// 构造函数（默认选项）
        /// </summary>
        /// <param name="certificate">证书</param>
        /// <param name="isServer">是否为服务器模式</param>
        public DtlsHandler(X509Certificate2 certificate, bool isServer)
            : this(certificate, isServer, new DtlsHandshakeOptions(), new DtlsEncryptionOptions())
        {
        }

        /// <summary>
        /// 处理收到的数据
        /// </summary>
        /// <param name="data">收到的数据</param>
        /// <returns>解密后的数据，如果需要发送响应则返回响应数据</returns>
        public byte[] ProcessData(byte[] data)
        {
            try
            {
                string message = Encoding.UTF8.GetString(data);

                if (!_isHandshakeComplete)
                {
                    // 处理握手
                    if (_isServer)
                    {
                        // 服务器端处理握手
                        if (message == "HELLO_DTLS")
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器收到DTLS握手请求");
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 开始DTLS {_handshakeOptions.ProtocolVersion} 握手过程");

                            // 生成安全的会话密钥和IV
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 生成会话密钥和IV");
                            _sharedKey = DtlsCryptoHelper.GenerateRandomKey(_encryptionOptions);
                            _iv        = DtlsCryptoHelper.GenerateRandomIV(_encryptionOptions);

                            _isHandshakeComplete = true;
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS {_handshakeOptions.ProtocolVersion} 握手完成");

                            // 发送密钥和IV（在实际应用中，这里应该使用非对称加密传输密钥）
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 发送握手响应，密钥长度: {_sharedKey.Length} 字节");
                            string response = $"DTLS_ESTABLISHED:{Convert.ToBase64String(_sharedKey)}:{Convert.ToBase64String(_iv)}";
                            return Encoding.UTF8.GetBytes(response);
                        }
                        // 在P2P场景中，服务器模式也需要能够处理握手响应
                        else if (message.StartsWith("DTLS_ESTABLISHED:"))
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 服务器收到DTLS握手响应");
                            try
                            {
                                string[] parts = message.Substring(16).Split(':');
                                if (parts.Length == 2)
                                {
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 解析对方发送的密钥和IV");
                                    _sharedKey           = Convert.FromBase64String(parts[0]);
                                    _iv                  = Convert.FromBase64String(parts[1]);
                                    _isHandshakeComplete = true;
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS {_handshakeOptions.ProtocolVersion} 握手完成");
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 收到密钥长度: {_sharedKey.Length} 字节");
                                    return Encoding.UTF8.GetBytes("DTLS_ESTABLISHED");
                                }
                            }
                            catch (Exception ex)
                            {
                                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 握手失败: {ex.Message}");
                                return null;
                            }
                        }
                    }
                    else
                    {
                        // 客户端处理握手响应
                        if (message.StartsWith("DTLS_ESTABLISHED:"))
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 客户端收到DTLS握手响应");
                            try
                            {
                                string[] parts = message.Substring(16).Split(':');
                                if (parts.Length == 2)
                                {
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 解析服务器发送的密钥和IV");
                                    _sharedKey           = Convert.FromBase64String(parts[0]);
                                    _iv                  = Convert.FromBase64String(parts[1]);
                                    _isHandshakeComplete = true;
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS {_handshakeOptions.ProtocolVersion} 握手完成");
                                    Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 收到密钥长度: {_sharedKey.Length} 字节");
                                    return Encoding.UTF8.GetBytes("DTLS_ESTABLISHED");
                                }
                            }
                            catch (Exception ex)
                            {
                                Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 握手失败: {ex.Message}");
                                return null;
                            }
                        }
                        // 在P2P场景中，客户端模式也需要能够处理握手请求
                        else if (message == "HELLO_DTLS")
                        {
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 客户端收到DTLS握手请求");
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 开始DTLS {_handshakeOptions.ProtocolVersion} 握手过程");

                            // 生成安全的会话密钥和IV
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 生成会话密钥和IV");
                            _sharedKey = DtlsCryptoHelper.GenerateRandomKey(_encryptionOptions);
                            _iv        = DtlsCryptoHelper.GenerateRandomIV(_encryptionOptions);

                            _isHandshakeComplete = true;
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] DTLS {_handshakeOptions.ProtocolVersion} 握手完成");

                            // 发送密钥和IV（在实际应用中，这里应该使用非对称加密传输密钥）
                            Console.WriteLine($"[{DateTime.Now:HH:mm:ss.fff}] 发送握手响应，密钥长度: {_sharedKey.Length} 字节");
                            string response = $"DTLS_ESTABLISHED:{Convert.ToBase64String(_sharedKey)}:{Convert.ToBase64String(_iv)}";
                            return Encoding.UTF8.GetBytes(response);
                        }
                    }


                    // 正常消息处理 - 解密收到的数据
                    if (_sharedKey != null && _iv != null)
                    {
                        try
                        {
                            // 解密数据
                            byte[] decryptedData = Decrypt(data);
                            if (decryptedData != null && decryptedData.Length > 0)
                            {
                                return decryptedData;
                            }
                            else
                            {
                                Console.WriteLine($"解密返回空数据，可能不是加密数据");
                                return null;
                            }
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine($"处理加密数据失败: {ex.Message}");
                            // 如果解密失败，尝试直接返回原始数据（可能是明文消息）
                            return data;
                        }
                    }

                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理数据失败: {ex.Message}");
            }

            return null;
        }

        /// <summary>
        /// 加密数据
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <returns>加密后的数据</returns>
        public byte[] Encrypt(byte[] data)
        {
            if (!_isHandshakeComplete || _sharedKey == null || _iv == null)
            {
                throw new InvalidOperationException("DTLS握手未完成，无法加密数据");
            }

            try
            {
                // 使用AES加密数据
                return DtlsCryptoHelper.EncryptAes(data, _sharedKey, _iv, _encryptionOptions);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"加密失败: {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// 解密数据
        /// </summary>
        /// <param name="data">要解密的数据</param>
        /// <returns>解密后的数据</returns>
        public byte[] Decrypt(byte[] data)
        {
            if (!_isHandshakeComplete || _sharedKey == null || _iv == null)
            {
                throw new InvalidOperationException("DTLS握手未完成，无法解密数据");
            }

            try
            {
                // 使用AES解密数据
                return DtlsCryptoHelper.DecryptAes(data, _sharedKey, _iv, _encryptionOptions);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"解密失败: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// 重置握手状态
        /// </summary>
        public void Reset()
        {
            _isHandshakeComplete = false;
            _sharedKey = null;
            _iv = null;
            _retryCount = 0;
        }
        
        /// <summary>
        /// 获取当前使用的协议版本
        /// </summary>
        public DtlsProtocolVersion ProtocolVersion
        {
            get { return _handshakeOptions.ProtocolVersion; }
        }
        
        /// <summary>
        /// 获取当前使用的加密选项
        /// </summary>
        public DtlsEncryptionOptions EncryptionOptions
        {
            get { return _encryptionOptions; }
        }
    }
}