using System;
using System.Net;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 客户端UDP会话类
    /// </summary>
    public class ClientUdpSession : UdpSession
    {
        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        public ClientUdpSession(EndPoint remoteEndPoint)
            : base(null, remoteEndPoint)
        {
            // 客户端会话不需要服务器引用
        }
    }
}