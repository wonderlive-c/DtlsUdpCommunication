using System;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 会话事件参数
    /// </summary>
    public class SessionEventArgs : EventArgs
    {
        /// <summary>
        /// 会话对象
        /// </summary>
        public UdpSession Session { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="session">会话对象</param>
        public SessionEventArgs(UdpSession session)
        {
            Session = session;
        }
    }
}