using System;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DtlsUdpLibrary
{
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
        public DtlsHandler(X509Certificate2 certificate, bool isServer)
        {
            _certificate = certificate;
            _isServer = isServer;
            _isHandshakeComplete = false;
            _sharedKey = null;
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
                            // 生成安全的会话密钥和IV
                            _sharedKey = DtlsCryptoHelper.GenerateRandomKey(32); // 256位AES密钥
                            _iv = DtlsCryptoHelper.GenerateRandomIV(16); // 128位IV
                            
                            _isHandshakeComplete = true;
                            Console.WriteLine("DTLS握手完成");
                            // 发送密钥和IV（在实际应用中，这里应该使用非对称加密传输密钥）
                            string response = $"DTLS_ESTABLISHED:{Convert.ToBase64String(_sharedKey)}:{Convert.ToBase64String(_iv)}";
                            return Encoding.UTF8.GetBytes(response);
                        }
                    }
                    else
                    {
                        // 客户端处理握手响应
                        if (message.StartsWith("DTLS_ESTABLISHED:"))
                        {
                            try
                            {
                                string[] parts = message.Substring(16).Split(':');
                                if (parts.Length == 2)
                                {
                                    _sharedKey = Convert.FromBase64String(parts[0]);
                                    _iv = Convert.FromBase64String(parts[1]);
                                    _isHandshakeComplete = true;
                                    Console.WriteLine("DTLS握手完成");
                                    return Encoding.UTF8.GetBytes("DTLS_ESTABLISHED");
                                }
                            }
                            catch (Exception ex)
                            {
                                Console.WriteLine($"握手失败: {ex.Message}");
                                return null;
                            }
                        }
                    }
                    return null;
                }

                // 正常消息处理 - 解密收到的数据
                if (_sharedKey != null && _iv != null)
                {
                    try
                    {
                        // 解密数据
                        byte[] decryptedData = Decrypt(data);
                        return decryptedData;
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"处理加密数据失败: {ex.Message}");
                        return null;
                    }
                }
                return null;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"处理数据失败: {ex.Message}");
                return null;
            }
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
                return DtlsCryptoHelper.EncryptAes(data, _sharedKey, _iv);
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
                return DtlsCryptoHelper.DecryptAes(data, _sharedKey, _iv);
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
        }
    }
}