using System.Net;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 会话状态枚举
    /// </summary>
    public enum SessionStatus
    {
        /// <summary>
        /// 初始化状态
        /// </summary>
        Initialized,
        
        /// <summary>
        /// 握手状态
        /// </summary>
        Handshaking,
        
        /// <summary>
        /// 已连接状态
        /// </summary>
        Connected,
        
        /// <summary>
        /// 正在关闭状态
        /// </summary>
        Closing,
        
        /// <summary>
        /// 已关闭状态
        /// </summary>
        Closed,
        
        /// <summary>
        /// 失败状态
        /// </summary>
        Failed
    }

    /// <summary>
    /// 会话接口定义
    /// 表示一个DTLS会话
    /// </summary>
    public interface ISession
    {
        /// <summary>
        /// 会话ID
        /// </summary>
        string SessionId { get; }

        /// <summary>
        /// 远程端点
        /// </summary>
        IPEndPoint RemoteEndPoint { get; }

        /// <summary>
        /// 会话状态
        /// </summary>
        SessionStatus Status { get; }

        /// <summary>
        /// 会话创建时间
        /// </summary>
        System.DateTime CreationTime { get; }

        /// <summary>
        /// 最后活动时间
        /// </summary>
        System.DateTime LastActivityTime { get; }

        /// <summary>
        /// 会话状态变更事件
        /// </summary>
        event System.EventHandler<SessionStatusChangedEventArgs> StatusChanged;

        /// <summary>
        /// 消息接收事件
        /// </summary>
        event System.EventHandler<SessionMessageReceivedEventArgs> MessageReceived;

        /// <summary>
        /// 执行DTLS握手
        /// </summary>
        Task HandshakeAsync();

        /// <summary>
        /// 发送数据
        /// </summary>
        /// <param name="data">要发送的数据</param>
        Task SendAsync(byte[] data);

        /// <summary>
        /// 处理接收到的数据
        /// </summary>
        /// <param name="data">接收到的数据</param>
        /// <returns>解密后的应用数据</returns>
        Task<byte[]> ProcessReceivedDataAsync(byte[] data);

        /// <summary>
        /// 关闭会话
        /// </summary>
        Task CloseAsync();
    }
}
