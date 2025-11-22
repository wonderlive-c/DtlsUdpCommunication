using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DtlsUdpLibrary;

namespace DtlsUdpBlazorApp.Services
{
    /// <summary>
    /// 证书管理服务，提供证书的生成、导入、导出等功能
    /// </summary>
    public class CertificateManagerService
    {
        private readonly ILogger<CertificateManagerService> _logger;
        private X509Certificate2? _currentCertificate;

        /// <summary>
        /// 当前使用的证书
        /// </summary>
        public X509Certificate2? CurrentCertificate => _currentCertificate;

        /// <summary>
        /// 证书是否有效
        /// </summary>
        public bool IsCertificateValid => _currentCertificate != null && 
            _currentCertificate.NotBefore <= DateTime.Now && 
            _currentCertificate.NotAfter >= DateTime.Now;

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="logger">日志记录器</param>
        public CertificateManagerService(ILogger<CertificateManagerService> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// 生成自签名证书
        /// </summary>
        /// <param name="subject">证书主题</param>
        /// <param name="organization">组织名称</param>
        /// <param name="organizationalUnit">组织单位</param>
        /// <param name="keySize">密钥长度</param>
        /// <param name="validityDays">有效期（天）</param>
        /// <returns>生成的证书</returns>
        public X509Certificate2 GenerateSelfSignedCertificate(string subject, string organization, 
            string organizationalUnit, int keySize = 2048, int validityDays = 365)
        {
            try
            {
                _logger.LogInformation($"开始生成自签名证书: {subject}");
                
                // 创建加密选项
                var encryptionOptions = new DtlsEncryptionOptions
                {
                    CertificateRsaKeySize = keySize,
                    CertificateValidityDays = validityDays
                };
                
                // 构建完整的主题名称
                string fullSubjectName = $"CN={subject}, O={organization}, OU={organizationalUnit}";
                
                // 使用DtlsCryptoHelper生成证书
                var certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate(
                    subjectName: fullSubjectName,
                    options: encryptionOptions);
                
                _currentCertificate = certificate;
                _logger.LogInformation("自签名证书生成成功");
                return certificate;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "生成自签名证书失败");
                throw;
            }
        }

        /// <summary>
        /// 从PFX文件导入证书
        /// </summary>
        /// <param name="certificateData">证书数据</param>
        /// <param name="password">证书密码</param>
        /// <returns>导入的证书</returns>
        public X509Certificate2 ImportCertificate(byte[] certificateData, string password = "")
        {
            try
            {
                _logger.LogInformation("开始导入证书");
                
                // 导入证书
                var certificate = new X509Certificate2(
                    certificateData,
                    password,
                    X509KeyStorageFlags.Exportable | 
                    X509KeyStorageFlags.PersistKeySet |
                    X509KeyStorageFlags.MachineKeySet);
                
                // 验证证书是否包含私钥（DTLS需要私钥）
                if (!certificate.HasPrivateKey)
                {
                    throw new InvalidOperationException("导入的证书没有私钥，无法用于DTLS通信");
                }
                
                _currentCertificate = certificate;
                _logger.LogInformation("证书导入成功");
                return certificate;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导入证书失败");
                throw;
            }
        }

        /// <summary>
        /// 导出证书为PFX格式
        /// </summary>
        /// <param name="password">导出密码</param>
        /// <returns>证书的字节数组</returns>
        public byte[] ExportCertificatePfx(string password = "")
        {
            if (_currentCertificate == null)
            {
                throw new InvalidOperationException("没有可导出的证书");
            }

            try
            {
                _logger.LogInformation("开始导出证书（PFX格式）");
                
                // 导出为PFX格式
                var pfxData = _currentCertificate.Export(
                    X509ContentType.Pfx,
                    password);
                
                _logger.LogInformation("证书导出成功");
                return pfxData;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导出证书失败");
                throw;
            }
        }

        /// <summary>
        /// 导出证书为CER格式（仅公钥）
        /// </summary>
        /// <returns>证书的字节数组</returns>
        public byte[] ExportCertificateCer()
        {
            if (_currentCertificate == null)
            {
                throw new InvalidOperationException("没有可导出的证书");
            }

            try
            {
                _logger.LogInformation("开始导出证书（CER格式）");
                
                // 导出为CER格式（仅公钥）
                var cerData = _currentCertificate.Export(X509ContentType.Cert);
                
                _logger.LogInformation("证书导出成功");
                return cerData;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导出证书失败");
                throw;
            }
        }

        /// <summary>
        /// 清除当前证书
        /// </summary>
        public void ClearCertificate()
        {
            try
            {
                if (_currentCertificate != null)
                {
                    // 在Windows上，需要安全地处置证书以释放资源
                    _currentCertificate.Dispose();
                    _currentCertificate = null;
                    _logger.LogInformation("证书已清除");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "清除证书失败");
                throw;
            }
        }

        /// <summary>
        /// 获取证书信息
        /// </summary>
        /// <returns>证书信息对象</returns>
        public CertificateInfo? GetCertificateInfo()
        {
            if (_currentCertificate == null)
            {
                return null;
            }

            try
            {
                // 使用现代API获取公钥信息，避免使用过时的PublicKey.Key
                int keySize = 0;
                try
                {
                    using (var rsa = _currentCertificate.GetRSAPublicKey())
                    {
                        if (rsa != null)
                        {
                            keySize = rsa.KeySize;
                        }
                        else
                        {
                            // 如果不是RSA密钥，尝试其他算法
                            using (var ecdsa = _currentCertificate.GetECDsaPublicKey())
                            {
                                if (ecdsa != null)
                                {
                                    keySize = ecdsa.KeySize;
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "无法获取证书密钥大小");
                    keySize = 0;
                }

                return new CertificateInfo
                {
                    Subject = _currentCertificate.Subject,
                    Issuer = _currentCertificate.Issuer,
                    SerialNumber = _currentCertificate.SerialNumber ?? string.Empty,
                    NotBefore = _currentCertificate.NotBefore,
                    NotAfter = _currentCertificate.NotAfter,
                    HasPrivateKey = _currentCertificate.HasPrivateKey,
                    KeyAlgorithm = _currentCertificate.GetKeyAlgorithm(),
                    KeySize = keySize,
                    SignatureAlgorithm = _currentCertificate.SignatureAlgorithm?.FriendlyName ?? string.Empty,
                    IsValid = IsCertificateValid
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "获取证书信息失败");
                throw;
            }
        }

        /// <summary>
        /// 验证证书是否有效
        /// </summary>
        /// <returns>证书是否有效</returns>
        public bool ValidateCertificate()
        {
            if (_currentCertificate == null)
            {
                return false;
            }

            try
            {
                // 检查证书是否在有效期内
                var now = DateTime.Now;
                if (now < _currentCertificate.NotBefore || now > _currentCertificate.NotAfter)
                {
                    return false;
                }

                // 检查证书是否有私钥
                if (!_currentCertificate.HasPrivateKey)
                {
                    return false;
                }

                // 验证证书链（对于自签名证书，这会失败，所以我们跳过这一步）
                // 但在生产环境中，应该验证证书链
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "验证证书失败");
                return false;
            }
        }
    }

    /// <summary>
    /// 证书信息类
    /// </summary>
    public class CertificateInfo
    {
        public string? Subject { get; set; } = string.Empty;
        public string? Issuer { get; set; } = string.Empty;
        public string? SerialNumber { get; set; } = string.Empty;
        public DateTime NotBefore { get; set; } = DateTime.MinValue;
        public DateTime NotAfter { get; set; } = DateTime.MinValue;
        public bool HasPrivateKey { get; set; } = false;
        public string? KeyAlgorithm { get; set; } = string.Empty;
        public int KeySize { get; set; } = 0;
        public string? SignatureAlgorithm { get; set; } = string.Empty;
        public bool IsValid { get; set; } = false;
    }
}