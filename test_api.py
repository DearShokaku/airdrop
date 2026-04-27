#!/usr/bin/env python3
"""测试API端点"""

import urllib.request
import json
import os

def test_api():
    """测试API端点"""
    base_url = 'http://localhost:8000'
    
    print("=" * 50)
    print("测试API端点")
    print("=" * 50)
    
    # 测试1: 访问文件列表API
    print("\n1. 测试文件列表API (/api/files)...")
    try:
        response = urllib.request.urlopen(f'{base_url}/api/files', timeout=5)
        print(f"   状态码: {response.status}")
        
        # 解析JSON响应
        data = json.loads(response.read().decode('utf-8'))
        print(f"   响应成功: {data.get('success')}")
        
        if data.get('success'):
            files = data.get('files', [])
            print(f"   文件数量: {len(files)}")
            
            if files:
                print("\n   文件列表:")
                for i, file in enumerate(files[:5], 1):
                    print(f"     {i}. {file['name']} ({file['size']})")
                if len(files) > 5:
                    print(f"     ... 还有 {len(files) - 5} 个文件")
            else:
                print("   (共享目录为空)")
        else:
            print(f"   错误: {data.get('message', '未知错误')}")
            
    except Exception as e:
        print(f"   失败: {e}")
        return False
    
    print("\n" + "=" * 50)
    print("API测试完成!")
    print("=" * 50)
    
    return True


if __name__ == '__main__':
    test_api()
