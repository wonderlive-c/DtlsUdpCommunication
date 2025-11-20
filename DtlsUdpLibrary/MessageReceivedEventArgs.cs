using System;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 消息接收事件参数
    /// </summary>
    public class MessageReceivedEventArgs : EventArgs
    {
        /// <summary>
        /// 消息内容
        /// </summary>
        public string Message { get; }

        /// <summary>
        /// 会话对象
        /// </summary>
        public UdpSession? Session { get; }

        /// <summary>
        /// 客户端ID
        /// </summary>
        public string ClientId { get; }

        /// <summary>
        /// 接收时间
        /// </summary>
        public DateTime ReceivedTime { get; }

        /// <summary>
        /// 构造函数 - 用于客户端模式
        /// </summary>
        /// <param name="message">消息内容</param>
        /// <param name="clientId">客户端ID</param>
        public MessageReceivedEventArgs(string message, string clientId)
        {
            Message = message ?? throw new ArgumentNullException(nameof(message));
            ClientId = clientId ?? throw new ArgumentNullException(nameof(clientId));
            Session = null;
            ReceivedTime = DateTime.Now;
        }

        /// <summary>
        /// 构造函数 - 用于服务器模式
        /// </summary>
        /// <param name="session">会话对象</param>
        /// <param name="message">消息内容</param>
        public MessageReceivedEventArgs(UdpSession session, string message)
        {
            Session = session ?? throw new ArgumentNullException(nameof(session));
            Message = message ?? throw new ArgumentNullException(nameof(message));
            ClientId = session.Id ?? string.Empty;
            ReceivedTime = DateTime.Now;
        }
    }
}