#!/usr/bin/env python3
"""
轻量级局域网文件共享Web服务
基于Python内置的http.server模块二次开发
"""

import os
import sys
import json
import socket
import urllib.parse
import html
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from datetime import datetime


class FileShareHandler(SimpleHTTPRequestHandler):
    """自定义文件共享请求处理器"""
    
    # 共享目录，默认为当前目录
    share_dir = os.getcwd()
    
    # 上传目录，默认为共享目录下的upload文件夹
    upload_dir = os.path.join(share_dir, 'uploads')
    
    # 确保上传目录存在
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir)
    
    def log_message(self, format, *args):
        """自定义日志格式"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        print(f"[{timestamp}] {self.client_address[0]} - {format % args}")
    
    def _is_path_safe(self, base_dir, target_path):
        """
        检查目标路径是否在基础目录内，防止目录遍历攻击
        
        Args:
            base_dir: 基础目录（允许访问的根目录）
            target_path: 目标路径（需要验证的路径）
        
        Returns:
            bool: 如果路径安全返回True，否则返回False
        """
        try:
            # 规范化路径，解析所有的 .. 和 .
            base_dir = os.path.abspath(base_dir)
            target_path = os.path.abspath(target_path)
            
            # 确保目标路径以基础目录开头
            # 使用 commonpath 检查公共路径，这是最安全的方法
            common_path = os.path.commonpath([base_dir, target_path])
            return common_path == base_dir
        except Exception:
            # 任何异常都视为不安全
            return False
    
    def _safe_join_path(self, base_dir, user_path):
        """
        安全地拼接路径，防止目录遍历攻击
        
        Args:
            base_dir: 基础目录（允许访问的根目录）
            user_path: 用户提供的路径部分
        
        Returns:
            tuple: (安全的绝对路径, 是否安全)
                - 如果路径安全，返回 (绝对路径, True)
                - 如果路径不安全，返回 (None, False)
        """
        try:
            # 对用户路径进行URL解码
            user_path = urllib.parse.unquote(user_path)
            
            # 规范化路径分隔符
            user_path = user_path.replace('\\', '/')
            
            # 检查路径中是否包含危险的模式
            # 这些模式可能被用于目录遍历攻击
            dangerous_patterns = [
                '..',           # 上级目录引用
                '%2e%2e',       # URL编码的 ..
                '%2E%2E',       # 大写的URL编码的 ..
                '....',         # 多个点，可能被解析为 ..
            ]
            
            # 检查原始路径和解码后的路径
            for pattern in dangerous_patterns:
                if pattern in user_path:
                    self.log_message(f"检测到潜在的目录遍历攻击: {user_path}")
                    return (None, False)
            
            # 拼接路径
            # 使用 os.path.normpath 规范化路径，但不解析 ..
            # 注意：我们需要手动确保路径安全
            target_path = os.path.join(base_dir, user_path)
            
            # 使用规范化路径进行安全检查
            # 这会解析所有的 .. 和 .
            normalized_target = os.path.abspath(target_path)
            normalized_base = os.path.abspath(base_dir)
            
            # 检查路径是否安全
            if not self._is_path_safe(normalized_base, normalized_target):
                self.log_message(f"路径安全检查失败: {user_path} -> {normalized_target}")
                return (None, False)
            
            # 额外的安全检查：确保规范化后的路径确实以基础目录开头
            # 这是双重保险
            if not normalized_target.startswith(normalized_base + os.sep) and \
               normalized_target != normalized_base:
                self.log_message(f"路径前缀检查失败: {normalized_target} 不在 {normalized_base} 内")
                return (None, False)
            
            return (normalized_target, True)
            
        except Exception as e:
            self.log_message(f"路径处理错误: {e}")
            return (None, False)
    
    def _sanitize_filename(self, filename):
        """
        净化文件名，移除或替换危险字符
        
        Args:
            filename: 原始文件名
        
        Returns:
            str: 净化后的安全文件名
        """
        try:
            # URL解码
            filename = urllib.parse.unquote(filename)
            
            # 移除路径分隔符
            filename = filename.replace('/', '_')
            filename = filename.replace('\\', '_')
            
            # 移除危险字符
            dangerous_chars = ['..', ':', '*', '?', '"', '<', '>', '|', '\0']
            for char in dangerous_chars:
                filename = filename.replace(char, '_')
            
            # 移除控制字符
            filename = ''.join(c for c in filename if c.isprintable() or c in (' ', '_', '-', '.'))
            
            # 确保文件名不为空
            if not filename or filename.strip() == '':
                filename = 'unnamed_file'
            
            # 确保文件名不以点开头（隐藏文件）
            if filename.startswith('.'):
                filename = '_' + filename
            
            return filename
            
        except Exception as e:
            self.log_message(f"文件名净化错误: {e}")
            return 'unnamed_file'
    
    def do_GET(self):
        """处理GET请求"""
        # 解析路径
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        
        # 处理文件下载请求
        if path.startswith('/download/'):
            self._handle_download(path)
            return
        
        # 处理文件列表请求（API）
        if path == '/api/files':
            self._handle_file_list_api()
            return
        
        # 处理主页面
        if path == '/' or path == '':
            self._handle_main_page()
            return
        
        # 对于其他路径，尝试处理静态文件或目录
        # 使用安全路径拼接，防止目录遍历攻击
        if path.startswith('/'):
            path = path[1:]
        
        # 安全地拼接路径
        file_path, is_safe = self._safe_join_path(self.share_dir, path)
        
        if not is_safe:
            # 路径不安全，记录日志并返回403禁止访问
            self.log_message(f"拒绝访问不安全的路径: {path}")
            self.send_response(403)
            self.send_header('Content-type', 'text/html; charset=utf-8')
            self.end_headers()
            
            forbidden_html = '''
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>403 - 禁止访问</title>
                <style>
                    body {
                        font-family: Arial, sans-serif;
                        background-color: #f5f5f5;
                        display: flex;
                        justify-content: center;
                        align-items: center;
                        height: 100vh;
                        margin: 0;
                    }
                    .container {
                        text-align: center;
                        padding: 20px;
                        background-color: white;
                        border-radius: 8px;
                        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.1);
                    }
                    h1 {
                        color: #dc3545;
                    }
                    a {
                        color: #007bff;
                        text-decoration: none;
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <h1>403 - 禁止访问</h1>
                    <p>您没有权限访问此资源</p>
                    <a href="/">返回首页</a>
                </div>
            </body>
            </html>
            '''
            self.wfile.write(forbidden_html.encode('utf-8'))
            return
        
        # 检查文件/目录是否存在
        if os.path.exists(file_path):
            if os.path.isfile(file_path):
                # 处理文件下载
                self._handle_file_download(file_path)
            else:
                # 处理目录，重定向到主页面
                self.send_response(301)
                self.send_header('Location', '/')
                self.end_headers()
        else:
            # 文件不存在，返回404
            self._handle_404()
    
    def do_POST(self):
        """处理POST请求"""
        # 解析路径
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        
        # 处理文件上传请求
        if path == '/upload':
            self._handle_upload()
            return
        
        # 其他POST请求返回405 Method Not Allowed
        self.send_response(405)
        self.send_header('Content-type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'Method Not Allowed')
    
    def _handle_main_page(self):
        """处理主页面请求"""
        # 生成HTML页面
        html_content = self._generate_html_page()
        
        # 发送响应
        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(html_content.encode('utf-8'))
    
    def _handle_file_list_api(self):
        """处理文件列表API请求"""
        # 获取共享目录下的文件列表
        files = []
        
        # 遍历共享目录
        for filename in os.listdir(self.share_dir):
            file_path = os.path.join(self.share_dir, filename)
            
            # 忽略隐藏文件和系统文件
            if filename.startswith('.') or filename == 'uploads':
                continue
            
            if os.path.isfile(file_path):
                # 获取文件信息
                file_stat = os.stat(file_path)
                file_size = self._format_file_size(file_stat.st_size)
                file_mtime = datetime.fromtimestamp(file_stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
                
                files.append({
                    'name': filename,
                    'size': file_size,
                    'size_bytes': file_stat.st_size,
                    'modified': file_mtime,
                    'download_url': f'/{filename}'
                })
        
        # 按修改时间排序，最新的在前
        files.sort(key=lambda x: x['modified'], reverse=True)
        
        # 返回JSON响应
        response = {
            'success': True,
            'files': files,
            'share_dir': self.share_dir
        }
        
        self.send_response(200)
        self.send_header('Content-type', 'application/json; charset=utf-8')
        self.end_headers()
        self.wfile.write(json.dumps(response, ensure_ascii=False).encode('utf-8'))
    
    def _handle_download(self, path):
        """处理文件下载请求"""
        # 解析文件路径
        filename = path[len('/download/'):]
        
        # 使用安全路径拼接，防止目录遍历攻击
        file_path, is_safe = self._safe_join_path(self.share_dir, filename)
        
        if not is_safe:
            # 路径不安全，记录日志并返回403禁止访问
            self.log_message(f"拒绝访问不安全的下载路径: {filename}")
            self.send_response(403)
            self.send_header('Content-type', 'application/json; charset=utf-8')
            self.end_headers()
            self.wfile.write(json.dumps({
                'success': False, 
                'message': '禁止访问此文件'
            }).encode('utf-8'))
            return
        
        # 检查文件是否存在
        if os.path.exists(file_path) and os.path.isfile(file_path):
            self._handle_file_download(file_path)
        else:
            self._handle_404()
    
    def _handle_file_download(self, file_path):
        """处理文件下载"""
        try:
            # 打开文件
            with open(file_path, 'rb') as f:
                # 发送响应头
                self.send_response(200)
                self.send_header('Content-type', 'application/octet-stream')
                self.send_header('Content-Disposition', f'attachment; filename="{os.path.basename(file_path)}"')
                self.send_header('Content-length', str(os.path.getsize(file_path)))
                self.end_headers()
                
                # 发送文件内容
                self.wfile.write(f.read())
        except Exception as e:
            self.log_error(f"文件下载错误: {e}")
            self._handle_500()
    
    def _handle_upload(self):
        """处理文件上传"""
        try:
            # 获取Content-Type
            content_type = self.headers.get('Content-Type', '')
            
            # 检查是否为multipart/form-data
            if 'multipart/form-data' not in content_type:
                self.send_response(400)
                self.send_header('Content-type', 'application/json; charset=utf-8')
                self.end_headers()
                self.wfile.write(json.dumps({'success': False, 'message': '无效的请求格式'}).encode('utf-8'))
                return
            
            # 获取边界
            boundary = content_type.split('boundary=')[1].encode('utf-8')
            
            # 获取Content-Length
            content_length = int(self.headers.get('Content-Length', 0))
            
            # 限制上传文件大小，防止DoS攻击（例如限制为100MB）
            max_upload_size = 100 * 1024 * 1024  # 100MB
            if content_length > max_upload_size:
                self.log_message(f"拒绝上传过大的文件: {content_length} bytes")
                self.send_response(413)
                self.send_header('Content-type', 'application/json; charset=utf-8')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'success': False, 
                    'message': f'文件过大，最大允许上传 {max_upload_size // (1024 * 1024)} MB'
                }).encode('utf-8'))
                return
            
            # 读取请求体
            body = self.rfile.read(content_length)
            
            # 解析multipart数据
            # 简单的解析实现，适用于单个文件上传
            parts = body.split(boundary)
            
            for part in parts:
                # 查找Content-Disposition头
                if b'Content-Disposition' in part:
                    # 查找filename
                    filename_match = part.find(b'filename="')
                    if filename_match != -1:
                        # 提取文件名
                        filename_start = filename_match + len(b'filename="')
                        filename_end = part.find(b'"', filename_start)
                        original_filename = part[filename_start:filename_end].decode('utf-8')
                        
                        # 跳过空文件名
                        if not original_filename:
                            continue
                        
                        # 净化文件名，防止目录遍历攻击
                        safe_filename = self._sanitize_filename(original_filename)
                        
                        # 记录文件名变化（如果有）
                        if safe_filename != original_filename:
                            self.log_message(f"文件名已净化: {original_filename} -> {safe_filename}")
                        
                        # 查找内容开始位置
                        content_start = part.find(b'\r\n\r\n') + 4
                        content_end = part.rfind(b'\r\n')
                        
                        # 提取文件内容
                        file_content = part[content_start:content_end]
                        
                        # 生成保存路径（避免重名）
                        # 首先安全地拼接路径
                        save_path, is_safe = self._safe_join_path(self.upload_dir, safe_filename)
                        
                        if not is_safe:
                            # 路径不安全，拒绝上传
                            self.log_message(f"拒绝上传文件到不安全的路径: {safe_filename}")
                            self.send_response(403)
                            self.send_header('Content-type', 'application/json; charset=utf-8')
                            self.end_headers()
                            self.wfile.write(json.dumps({
                                'success': False, 
                                'message': '禁止上传到此路径'
                            }).encode('utf-8'))
                            return
                        
                        # 处理重名文件
                        # 注意：我们需要重新处理，因为_safe_join_path已经规范化了路径
                        base_save_path = save_path
                        counter = 1
                        while os.path.exists(save_path):
                            name, ext = os.path.splitext(safe_filename)
                            new_filename = f"{name}_{counter}{ext}"
                            save_path, is_safe = self._safe_join_path(self.upload_dir, new_filename)
                            if not is_safe:
                                # 理论上不应该发生，因为文件名已经被净化
                                self.log_message(f"重名处理时路径安全检查失败: {new_filename}")
                                self.send_response(500)
                                self.send_header('Content-type', 'application/json; charset=utf-8')
                                self.end_headers()
                                self.wfile.write(json.dumps({
                                    'success': False, 
                                    'message': '文件名处理错误'
                                }).encode('utf-8'))
                                return
                            counter += 1
                        
                        # 最终安全检查：确保保存路径确实在上传目录内
                        # 这是双重保险
                        normalized_upload_dir = os.path.abspath(self.upload_dir)
                        normalized_save_path = os.path.abspath(save_path)
                        
                        if not self._is_path_safe(normalized_upload_dir, normalized_save_path):
                            self.log_message(f"最终路径安全检查失败: {normalized_save_path}")
                            self.send_response(403)
                            self.send_header('Content-type', 'application/json; charset=utf-8')
                            self.end_headers()
                            self.wfile.write(json.dumps({
                                'success': False, 
                                'message': '禁止上传到此路径'
                            }).encode('utf-8'))
                            return
                        
                        # 保存文件
                        with open(save_path, 'wb') as f:
                            f.write(file_content)
                        
                        self.log_message(f"文件上传成功: {original_filename} -> {save_path}")
                        
                        # 返回成功响应
                        response = {
                            'success': True,
                            'message': f'文件上传成功: {safe_filename}',
                            'filename': safe_filename,
                            'original_filename': original_filename
                        }
                        
                        self.send_response(200)
                        self.send_header('Content-type', 'application/json; charset=utf-8')
                        self.end_headers()
                        self.wfile.write(json.dumps(response, ensure_ascii=False).encode('utf-8'))
                        return
            
            # 如果没有找到文件
            self.send_response(400)
            self.send_header('Content-type', 'application/json; charset=utf-8')
            self.end_headers()
            self.wfile.write(json.dumps({'success': False, 'message': '未找到上传的文件'}).encode('utf-8'))
            
        except Exception as e:
            self.log_error(f"文件上传错误: {e}")
            self.send_response(500)
            self.send_header('Content-type', 'application/json; charset=utf-8')
            self.end_headers()
            self.wfile.write(json.dumps({'success': False, 'message': f'上传失败: {str(e)}'}).encode('utf-8'))
    
    def _handle_404(self):
        """处理404错误"""
        self.send_response(404)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        
        error_html = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>404 - 页面未找到</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    background-color: #f5f5f5;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    height: 100vh;
                    margin: 0;
                }}
                .container {{
                    text-align: center;
                    padding: 20px;
                    background-color: white;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.1);
                }}
                h1 {{
                    color: #333;
                }}
                a {{
                    color: #007bff;
                    text-decoration: none;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>404 - 页面未找到</h1>
                <p>您访问的页面不存在</p>
                <a href="/">返回首页</a>
            </div>
        </body>
        </html>
        '''
        
        self.wfile.write(error_html.encode('utf-8'))
    
    def _handle_500(self):
        """处理500错误"""
        self.send_response(500)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        
        error_html = f'''
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>500 - 服务器错误</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    background-color: #f5f5f5;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    height: 100vh;
                    margin: 0;
                }}
                .container {{
                    text-align: center;
                    padding: 20px;
                    background-color: white;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.1);
                }}
                h1 {{
                    color: #333;
                }}
                a {{
                    color: #007bff;
                    text-decoration: none;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>500 - 服务器内部错误</h1>
                <p>服务器处理您的请求时出错</p>
                <a href="/">返回首页</a>
            </div>
        </body>
        </html>
        '''
        
        self.wfile.write(error_html.encode('utf-8'))
    
    def _format_file_size(self, size_bytes):
        """格式化文件大小"""
        if size_bytes < 1024:
            return f"{size_bytes} B"
        elif size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.2f} KB"
        elif size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.2f} MB"
        else:
            return f"{size_bytes / (1024 * 1024 * 1024):.2f} GB"
    
    def _generate_html_page(self):
        """生成主HTML页面"""
        # 获取本机IP地址
        ip_address = self._get_local_ip()
        
        # 生成HTML
        html_content = f'''
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>局域网文件共享</title>
            <style>
                * {{
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }}
                
                body {{
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
                    background-color: #f8f9fa;
                    color: #333;
                    line-height: 1.6;
                    padding: 20px;
                }}
                
                .container {{
                    max-width: 800px;
                    margin: 0 auto;
                }}
                
                h1 {{
                    text-align: center;
                    color: #2c3e50;
                    margin-bottom: 20px;
                    font-size: 24px;
                }}
                
                .info-card {{
                    background-color: white;
                    border-radius: 8px;
                    padding: 15px;
                    margin-bottom: 20px;
                    box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
                }}
                
                .info-item {{
                    margin-bottom: 10px;
                    font-size: 14px;
                }}
                
                .info-item:last-child {{
                    margin-bottom: 0;
                }}
                
                .info-label {{
                    font-weight: bold;
                    color: #555;
                }}
                
                .upload-section {{
                    background-color: white;
                    border-radius: 8px;
                    padding: 20px;
                    margin-bottom: 20px;
                    box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
                }}
                
                .upload-section h2 {{
                    font-size: 18px;
                    margin-bottom: 15px;
                    color: #2c3e50;
                }}
                
                .upload-area {{
                    border: 2px dashed #ced4da;
                    border-radius: 8px;
                    padding: 30px;
                    text-align: center;
                    transition: border-color 0.3s ease;
                    cursor: pointer;
                }}
                
                .upload-area:hover {{
                    border-color: #007bff;
                }}
                
                .upload-area.dragover {{
                    border-color: #007bff;
                    background-color: #f0f8ff;
                }}
                
                .upload-icon {{
                    font-size: 48px;
                    color: #6c757d;
                    margin-bottom: 15px;
                }}
                
                .upload-text {{
                    color: #6c757d;
                    margin-bottom: 10px;
                }}
                
                .file-input {{
                    display: none;
                }}
                
                .upload-btn {{
                    background-color: #007bff;
                    color: white;
                    border: none;
                    padding: 10px 20px;
                    border-radius: 5px;
                    cursor: pointer;
                    font-size: 14px;
                    transition: background-color 0.3s ease;
                    margin-top: 10px;
                }}
                
                .upload-btn:hover {{
                    background-color: #0056b3;
                }}
                
                .upload-btn:disabled {{
                    background-color: #6c757d;
                    cursor: not-allowed;
                }}
                
                .progress-container {{
                    display: none;
                    margin-top: 15px;
                }}
                
                .progress-bar {{
                    width: 100%;
                    height: 8px;
                    background-color: #e9ecef;
                    border-radius: 4px;
                    overflow: hidden;
                }}
                
                .progress-value {{
                    height: 100%;
                    width: 0%;
                    background-color: #28a745;
                    transition: width 0.3s ease;
                }}
                
                .progress-text {{
                    text-align: center;
                    margin-top: 5px;
                    font-size: 12px;
                    color: #6c757d;
                }}
                
                .file-section {{
                    background-color: white;
                    border-radius: 8px;
                    padding: 20px;
                    box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
                }}
                
                .file-section h2 {{
                    font-size: 18px;
                    margin-bottom: 15px;
                    color: #2c3e50;
                }}
                
                .file-list {{
                    list-style: none;
                }}
                
                .file-item {{
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    padding: 12px;
                    border-radius: 5px;
                    margin-bottom: 10px;
                    background-color: #f8f9fa;
                    transition: background-color 0.3s ease;
                }}
                
                .file-item:hover {{
                    background-color: #e9ecef;
                }}
                
                .file-item:last-child {{
                    margin-bottom: 0;
                }}
                
                .file-info {{
                    display: flex;
                    align-items: center;
                    flex: 1;
                    min-width: 0;
                }}
                
                .file-icon {{
                    font-size: 24px;
                    margin-right: 12px;
                    color: #6c757d;
                }}
                
                .file-details {{
                    min-width: 0;
                }}
                
                .file-name {{
                    font-weight: 500;
                    margin-bottom: 4px;
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }}
                
                .file-meta {{
                    font-size: 12px;
                    color: #6c757d;
                }}
                
                .file-actions {{
                    margin-left: 10px;
                }}
                
                .download-btn {{
                    background-color: #28a745;
                    color: white;
                    border: none;
                    padding: 8px 15px;
                    border-radius: 5px;
                    cursor: pointer;
                    font-size: 13px;
                    transition: background-color 0.3s ease;
                    text-decoration: none;
                    display: inline-block;
                }}
                
                .download-btn:hover {{
                    background-color: #218838;
                }}
                
                .empty-message {{
                    text-align: center;
                    padding: 40px 20px;
                    color: #6c757d;
                }}
                
                .empty-icon {{
                    font-size: 48px;
                    margin-bottom: 15px;
                    color: #dee2e6;
                }}
                
                .message {{
                    position: fixed;
                    top: 20px;
                    left: 50%;
                    transform: translateX(-50%);
                    padding: 12px 20px;
                    border-radius: 5px;
                    color: white;
                    font-size: 14px;
                    z-index: 1000;
                    box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
                    display: none;
                }}
                
                .message.success {{
                    background-color: #28a745;
                }}
                
                .message.error {{
                    background-color: #dc3545;
                }}
                
                @media (max-width: 600px) {{
                    body {{
                        padding: 10px;
                    }}
                    
                    h1 {{
                        font-size: 20px;
                    }}
                    
                    .info-card, .upload-section, .file-section {{
                        padding: 15px;
                    }}
                    
                    .upload-area {{
                        padding: 20px;
                    }}
                    
                    .file-item {{
                        flex-direction: column;
                        align-items: flex-start;
                    }}
                    
                    .file-actions {{
                        margin-left: 0;
                        margin-top: 10px;
                        width: 100%;
                    }}
                    
                    .download-btn {{
                        width: 100%;
                        text-align: center;
                    }}
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>📁 局域网文件共享</h1>
                
                <div class="info-card">
                    <div class="info-item">
                        <span class="info-label">访问地址:</span> http://{ip_address}:8000
                    </div>
                    <div class="info-item">
                        <span class="info-label">共享目录:</span> {html.escape(self.share_dir)}
                    </div>
                    <div class="info-item">
                        <span class="info-label">上传目录:</span> {html.escape(self.upload_dir)}
                    </div>
                </div>
                
                <div class="upload-section">
                    <h2>📤 上传文件</h2>
                    <div class="upload-area" id="uploadArea">
                        <div class="upload-icon">📥</div>
                        <div class="upload-text">拖放文件到此处，或点击选择文件</div>
                        <input type="file" id="fileInput" class="file-input" multiple>
                        <button class="upload-btn" id="selectFileBtn">选择文件</button>
                    </div>
                    
                    <div class="progress-container" id="progressContainer">
                        <div class="progress-bar">
                            <div class="progress-value" id="progressValue"></div>
                        </div>
                        <div class="progress-text" id="progressText">上传中... 0%</div>
                    </div>
                </div>
                
                <div class="file-section">
                    <h2>📂 共享文件列表</h2>
                    <ul class="file-list" id="fileList">
                        <!-- 文件列表将通过JavaScript动态加载 -->
                    </ul>
                </div>
            </div>
            
            <div class="message" id="message"></div>
            
            <script>
                // DOM元素
                const uploadArea = document.getElementById('uploadArea');
                const fileInput = document.getElementById('fileInput');
                const selectFileBtn = document.getElementById('selectFileBtn');
                const fileList = document.getElementById('fileList');
                const message = document.getElementById('message');
                const progressContainer = document.getElementById('progressContainer');
                const progressValue = document.getElementById('progressValue');
                const progressText = document.getElementById('progressText');
                
                // 文件类型图标映射
                const fileIcons = {{
                    'image': '🖼️',
                    'video': '🎬',
                    'audio': '🎵',
                    'document': '📄',
                    'pdf': '📑',
                    'excel': '📊',
                    'word': '📝',
                    'ppt': '📽️',
                    'archive': '📦',
                    'code': '💻',
                    'default': '📄'
                }};
                
                // 获取文件类型
                function getFileType(filename) {{
                    const ext = filename.split('.').pop().toLowerCase();
                    
                    // 图片
                    if (['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'ico'].includes(ext)) {{
                        return 'image';
                    }}
                    // 视频
                    if (['mp4', 'avi', 'mov', 'wmv', 'mkv', 'flv', 'webm'].includes(ext)) {{
                        return 'video';
                    }}
                    // 音频
                    if (['mp3', 'wav', 'ogg', 'flac', 'aac', 'wma'].includes(ext)) {{
                        return 'audio';
                    }}
                    // 文档
                    if (['txt', 'md', 'json', 'xml', 'csv', 'log'].includes(ext)) {{
                        return 'document';
                    }}
                    // PDF
                    if (ext === 'pdf') {{
                        return 'pdf';
                    }}
                    // Excel
                    if (['xls', 'xlsx', 'ods'].includes(ext)) {{
                        return 'excel';
                    }}
                    // Word
                    if (['doc', 'docx', 'odt'].includes(ext)) {{
                        return 'word';
                    }}
                    // PPT
                    if (['ppt', 'pptx', 'odp'].includes(ext)) {{
                        return 'ppt';
                    }}
                    // 压缩包
                    if (['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz'].includes(ext)) {{
                        return 'archive';
                    }}
                    // 代码
                    if (['py', 'js', 'ts', 'html', 'css', 'java', 'c', 'cpp', 'go', 'rs', 'php', 'rb', 'swift', 'kt'].includes(ext)) {{
                        return 'code';
                    }}
                    
                    return 'default';
                }}
                
                // 显示消息
                function showMessage(text, type = 'success') {{
                    message.textContent = text;
                    message.className = `message ${{type}}`;
                    message.style.display = 'block';
                    
                    setTimeout(() => {{
                        message.style.display = 'none';
                    }}, 3000);
                }}
                
                // 加载文件列表
                async function loadFileList() {{
                    try {{
                        const response = await fetch('/api/files');
                        const data = await response.json();
                        
                        if (data.success) {{
                            renderFileList(data.files);
                        }} else {{
                            showMessage('加载文件列表失败', 'error');
                        }}
                    }} catch (error) {{
                        console.error('加载文件列表错误:', error);
                        showMessage('加载文件列表失败', 'error');
                    }}
                }}
                
                // 渲染文件列表
                function renderFileList(files) {{
                    if (files.length === 0) {{
                        fileList.innerHTML = `
                            <li class="empty-message">
                                <div class="empty-icon">📭</div>
                                <p>共享目录下暂无文件</p>
                            </li>
                        `;
                        return;
                    }}
                    
                    fileList.innerHTML = files.map(file => {{
                        const fileType = getFileType(file.name);
                        const icon = fileIcons[fileType] || fileIcons.default;
                        
                        return `
                            <li class="file-item">
                                <div class="file-info">
                                    <div class="file-icon">${{icon}}</div>
                                    <div class="file-details">
                                        <div class="file-name">${{file.name}}</div>
                                        <div class="file-meta">
                                            ${{file.size}} • ${{file.modified}}
                                        </div>
                                    </div>
                                </div>
                                <div class="file-actions">
                                    <a href="${{file.download_url}}" class="download-btn" download>下载</a>
                                </div>
                            </li>
                        `;
                    }}).join('');
                }}
                
                // 上传文件
                async function uploadFile(file) {{
                    const formData = new FormData();
                    formData.append('file', file);
                    
                    const xhr = new XMLHttpRequest();
                    
                    return new Promise((resolve, reject) => {{
                        xhr.upload.addEventListener('progress', (event) => {{
                            if (event.lengthComputable) {{
                                const percentComplete = (event.loaded / event.total) * 100;
                                progressValue.style.width = `${{percentComplete}}%`;
                                progressText.textContent = `上传中... ${{Math.round(percentComplete)}}%`;
                            }}
                        }});
                        
                        xhr.addEventListener('load', () => {{
                            if (xhr.status === 200) {{
                                try {{
                                    const response = JSON.parse(xhr.responseText);
                                    if (response.success) {{
                                        resolve(response);
                                    }} else {{
                                        reject(new Error(response.message));
                                    }}
                                }} catch (error) {{
                                    reject(new Error('解析响应失败'));
                                }}
                            }} else {{
                                reject(new Error(`上传失败，状态码: ${{xhr.status}}`));
                            }}
                        }});
                        
                        xhr.addEventListener('error', () => {{
                            reject(new Error('上传过程中发生错误'));
                        }});
                        
                        xhr.open('POST', '/upload');
                        xhr.send(formData);
                    }});
                }}
                
                // 处理文件选择
                async function handleFiles(files) {{
                    if (files.length === 0) {{
                        return;
                    }}
                    
                    // 显示进度条
                    progressContainer.style.display = 'block';
                    progressValue.style.width = '0%';
                    progressText.textContent = '准备上传...';
                    
                    try {{
                        // 逐个上传文件
                        for (let i = 0; i < files.length; i++) {{
                            const file = files[i];
                            progressText.textContent = `正在上传: ${{file.name}}`;
                            
                            try {{
                                const result = await uploadFile(file);
                                showMessage(`文件上传成功: ${{file.name}}`);
                            }} catch (error) {{
                                console.error('上传错误:', error);
                                showMessage(`文件上传失败: ${{file.name}} - ${{error.message}}`, 'error');
                            }}
                        }}
                        
                        // 刷新文件列表
                        loadFileList();
                        
                    }} catch (error) {{
                        console.error('处理文件错误:', error);
                        showMessage('处理文件时发生错误', 'error');
                    }} finally {{
                        // 隐藏进度条
                        setTimeout(() => {{
                            progressContainer.style.display = 'none';
                            progressValue.style.width = '0%';
                        }}, 1000);
                    }}
                }}
                
                // 事件监听
                selectFileBtn.addEventListener('click', () => {{
                    fileInput.click();
                }});
                
                uploadArea.addEventListener('click', (e) => {{
                    if (e.target === uploadArea || e.target === fileInput) {{
                        fileInput.click();
                    }}
                }});
                
                fileInput.addEventListener('change', () => {{
                    handleFiles(fileInput.files);
                    // 重置文件输入，允许选择相同的文件
                    fileInput.value = '';
                }});
                
                // 拖放功能
                uploadArea.addEventListener('dragover', (e) => {{
                    e.preventDefault();
                    uploadArea.classList.add('dragover');
                }});
                
                uploadArea.addEventListener('dragleave', () => {{
                    uploadArea.classList.remove('dragover');
                }});
                
                uploadArea.addEventListener('drop', (e) => {{
                    e.preventDefault();
                    uploadArea.classList.remove('dragover');
                    
                    const files = e.dataTransfer.files;
                    handleFiles(files);
                }});
                
                // 页面加载时加载文件列表
                window.addEventListener('DOMContentLoaded', loadFileList);
            </script>
        </body>
        </html>
        '''
        
        return html_content
    
    def _get_local_ip(self):
        """获取本机IP地址（多种回退机制）"""
        ip_address = get_local_ip()
        return ip_address


def get_local_ip():
    """获取本机IP地址的独立函数（多种回退机制）
    
    策略优先级：
    1. 尝试连接到外部服务器（如8.8.8.8）获取IP
    2. 尝试UDP广播到局域网
    3. 遍历所有网络接口获取非本地回环IP
    4. 最后回退到localhost
    """
    # 策略1: 尝试连接到外部服务器
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 设置超时，避免在无网络时阻塞
        s.settimeout(2)
        # 连接到一个公共DNS服务器，这样可以获取本机用于外网连接的IP
        s.connect(("8.8.8.8", 80))
        ip_address = s.getsockname()[0]
        s.close()
        # 确保不是本地回环地址
        if ip_address != "127.0.0.1" and not ip_address.startswith("127."):
            return ip_address
    except Exception:
        pass
    
    # 策略2: 尝试UDP广播
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        # 尝试连接到广播地址
        s.connect(("255.255.255.255", 1))
        ip_address = s.getsockname()[0]
        s.close()
        if ip_address != "127.0.0.1" and not ip_address.startswith("127."):
            return ip_address
    except Exception:
        pass
    
    # 策略3: 遍历所有网络接口
    try:
        # 获取所有网络接口信息
        # 注意：这是一个简化的实现，可能在某些系统上需要更复杂的处理
        # 尝试获取主机名对应的所有IP
        hostname = socket.gethostname()
        try:
            # 获取所有地址信息
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_INET)
            ip_addresses = [addr[4][0] for addr in addr_info]
            
            # 筛选非本地回环地址
            valid_ips = []
            for ip in ip_addresses:
                if ip != "127.0.0.1" and not ip.startswith("127."):
                    valid_ips.append(ip)
            
            if valid_ips:
                # 优先返回局域网地址（192.168.x.x, 10.x.x.x, 172.16-31.x.x）
                for ip in valid_ips:
                    if ip.startswith("192.168.") or ip.startswith("10."):
                        return ip
                for ip in valid_ips:
                    parts = ip.split(".")
                    if len(parts) == 4 and parts[0] == "172" and 16 <= int(parts[1]) <= 31:
                        return ip
                # 如果没有局域网地址，返回第一个有效IP
                return valid_ips[0]
        except Exception:
            pass
    except Exception:
        pass
    
    # 策略4: 最后回退到localhost
    return "127.0.0.1"


def main():
    """主函数"""
    # 解析命令行参数
    import argparse
    parser = argparse.ArgumentParser(description='轻量级局域网文件共享Web服务')
    parser.add_argument('-p', '--port', type=int, default=8000, help='服务端口号 (默认: 8000)')
    parser.add_argument('-d', '--directory', type=str, default=os.getcwd(), help='共享目录 (默认: 当前目录)')
    parser.add_argument('-u', '--upload-dir', type=str, help='上传目录 (默认: 共享目录下的uploads文件夹)')
    
    args = parser.parse_args()
    
    # 设置共享目录
    FileShareHandler.share_dir = os.path.abspath(args.directory)
    
    # 设置上传目录
    if args.upload_dir:
        FileShareHandler.upload_dir = os.path.abspath(args.upload_dir)
    else:
        FileShareHandler.upload_dir = os.path.join(FileShareHandler.share_dir, 'uploads')
    
    # 确保上传目录存在
    if not os.path.exists(FileShareHandler.upload_dir):
        os.makedirs(FileShareHandler.upload_dir)
        print(f"已创建上传目录: {FileShareHandler.upload_dir}")
    
    # 获取本机IP地址（使用多种回退机制）
    ip_address = get_local_ip()
    
    # 启动服务器
    server_address = ('0.0.0.0', args.port)
    httpd = ThreadingHTTPServer(server_address, FileShareHandler)
    
    print("=" * 50)
    print("局域网文件共享服务已启动!")
    print("=" * 50)
    print(f"共享目录: {FileShareHandler.share_dir}")
    print(f"上传目录: {FileShareHandler.upload_dir}")
    print(f"访问地址: http://{ip_address}:{args.port}")
    print(f"本地访问: http://localhost:{args.port}")
    print("=" * 50)
    print("按 Ctrl+C 停止服务")
    print("=" * 50)
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止")
        httpd.shutdown()


if __name__ == '__main__':
    main()
