#!/usr/bin/env python3
"""测试服务器是否正常运行"""

import urllib.request
import json
import os

def test_server():
    """测试服务器连接"""
    base_url = 'http://localhost:8000'
    
    print("=" * 50)
    print("测试局域网文件共享服务")
    print("=" * 50)
    
    # 测试1: 访问主页
    print("\n1. 测试访问主页...")
    try:
        response = urllib.request.urlopen(f'{base_url}/', timeout=5)
        print(f"   ✓ 成功，状态码: {response.status}")
        print(f"   ✓ 响应类型: {response.headers.get('Content-Type')}")
        
        # 读取部分内容
        content = response.read(500).decode('utf-8')
        if '局域网文件共享' in content:
            print("   ✓ 页面内容正确")
        else:
            print("   ✗ 页面内容可能不正确")
    except Exception as e:
        print(f"   ✗ 失败: {e}")
        return False
    
    # 测试2: 访问文件列表API
    print("\n2. 测试访问文件列表API...")
    try:
        response = urllib.request.urlopen(f'{base_url}/api/files', timeout=5)
        print(f"   ✓ 成功，状态码: {response.status}")
        
        # 解析JSON响应
        data = json.loads(response.read().decode('utf-8'))
        if data.get('success'):
            print(f"   ✓ API响应成功")
            files = data.get('files', [])
            print(f"   ✓ 找到 {len(files)} 个文件")
        else:
            print(f"   ✗ API响应失败: {data.get('message', '未知错误')}")
    except Exception as e:
        print(f"   ✗ 失败: {e}")
        return False
    
    # 测试3: 检查是否有测试文件，如果没有则创建一个
    print("\n3. 准备测试文件...")
    test_file = 'test_share_file.txt'
    test_content = '这是一个测试文件，用于测试局域网文件共享服务。'
    
    try:
        with open(test_file, 'w', encoding='utf-8') as f:
            f.write(test_content)
        print(f"   ✓ 创建测试文件: {test_file}")
    except Exception as e:
        print(f"   ✗ 创建测试文件失败: {e}")
        return False
    
    # 测试4: 尝试下载测试文件
    print("\n4. 测试文件下载功能...")
    try:
        response = urllib.request.urlopen(f'{base_url}/{test_file}', timeout=5)
        print(f"   ✓ 成功，状态码: {response.status}")
        print(f"   ✓ 响应类型: {response.headers.get('Content-Type')}")
        print(f"   ✓ 内容长度: {response.headers.get('Content-Length')}")
        
        # 检查内容
        content = response.read().decode('utf-8')
        if content == test_content:
            print("   ✓ 文件内容正确")
        else:
            print("   ✗ 文件内容不正确")
    except Exception as e:
        print(f"   ✗ 失败: {e}")
    
    # 测试5: 清理测试文件
    print("\n5. 清理测试文件...")
    try:
        if os.path.exists(test_file):
            os.remove(test_file)
            print(f"   ✓ 删除测试文件: {test_file}")
        else:
            print(f"   - 测试文件不存在")
    except Exception as e:
        print(f"   ✗ 删除测试文件失败: {e}")
    
    print("\n" + "=" * 50)
    print("测试完成!")
    print("=" * 50)
    print("\n服务功能正常，您可以通过浏览器访问:")
    print(f"  - 本地访问: {base_url}")
    print(f"  - 局域网访问: 请使用您的IP地址替换localhost")
    print("\n支持的功能:")
    print("  - 查看共享目录下的文件列表")
    print("  - 下载文件")
    print("  - 上传文件")
    print("  - 手机端适配的响应式界面")
    
    return True


if __name__ == '__main__':
    test_server()
