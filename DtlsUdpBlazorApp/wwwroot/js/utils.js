/**
 * 保存文件到本地
 * @param {string} fileName - 文件名
 * @param {string} base64Content - Base64编码的文件内容
 */
function saveAsFile(fileName, base64Content) {
    // 解码Base64内容
    const byteCharacters = atob(base64Content);
    const byteNumbers = new Array(byteCharacters.length);
    
    for (let i = 0; i < byteCharacters.length; i++) {
        byteNumbers[i] = byteCharacters.charCodeAt(i);
    }
    
    // 创建Uint8Array
    const byteArray = new Uint8Array(byteNumbers);
    
    // 创建Blob对象
    const blob = new Blob([byteArray], { type: 'application/json' });
    
    // 创建下载链接
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    
    // 设置下载属性
    link.href = url;
    link.download = fileName;
    link.style.display = 'none';
    
    // 添加到文档并触发点击
    document.body.appendChild(link);
    link.click();
    
    // 清理
    setTimeout(() => {
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
    }, 100);
}