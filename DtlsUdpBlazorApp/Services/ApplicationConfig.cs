using DtlsUdpLibrary;

namespace DtlsUdpBlazorApp.Services;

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