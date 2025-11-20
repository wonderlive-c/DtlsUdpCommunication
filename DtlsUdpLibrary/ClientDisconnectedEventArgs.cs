using System;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 客户端断开连接事件参数
    /// </summary>
    public class ClientDisconnectedEventArgs : EventArgs
    {
        /// <summary>
        /// 断开连接的客户端会话
        /// </summary>
        public UdpSession Session { get; }

        /// <summary>
        /// 断开连接时间
        /// </summary>
        public DateTime DisconnectedTime { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="session">客户端会话</param>
        public ClientDisconnectedEventArgs(UdpSession session)
        {
            Session = session;
            DisconnectedTime = DateTime.Now;
        }
    }
}