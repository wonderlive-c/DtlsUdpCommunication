using System;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 客户端连接事件参数
    /// </summary>
    public class ClientConnectedEventArgs : EventArgs
    {
        /// <summary>
        /// 连接的客户端会话
        /// </summary>
        public UdpSession Session { get; }

        /// <summary>
        /// 连接时间
        /// </summary>
        public DateTime ConnectedTime { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="session">客户端会话</param>
        public ClientConnectedEventArgs(UdpSession session)
        {
            Session = session;
            ConnectedTime = DateTime.Now;
        }
    }
}