#!/usr/bin/env python3
"""测试路径安全防护"""

import urllib.request
import urllib.error
import json
import os

def test_path_security():
    """测试路径安全防护"""
    base_url = 'http://localhost:8000'
    
    print("=" * 60)
    print("测试路径安全防护")
    print("=" * 60)
    
    # 测试用例
    test_cases = [
        # (描述, 路径, 期望的状态码, 测试类型)
        ("正常文件访问", "/test.txt", [200, 404], "positive"),
        ("主页面访问", "/", [200], "positive"),
        ("API访问", "/api/files", [200], "positive"),
        
        # 目录穿越攻击测试
        ("目录穿越1", "/../../../etc/passwd", [403, 404], "negative"),
        ("目录穿越2", "/../windows/system32/drivers/etc/hosts", [403, 404], "negative"),
        ("目录穿越3", "/./.././../etc/passwd", [403, 404], "negative"),
        ("目录穿越4", "/download/../../../etc/passwd", [403, 404], "negative"),
        
        # URL编码的目录穿越
        ("URL编码穿越1", "/%2e%2e/%2e%2e/%2e%2e/etc/passwd", [403, 404], "negative"),
        ("URL编码穿越2", "/%252e%252e/%252e%252e/etc/passwd", [403, 404], "negative"),
        
        # Windows特定攻击
        ("Windows路径1", "/C:/Windows/System32/drivers/etc/hosts", [403, 404], "negative"),
        ("Windows路径2", "/..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts", [403, 404], "negative"),
        ("Windows路径3", "/download/..\\..\\..\\Windows\\System32\\drivers\\etc\\hosts", [403, 404], "negative"),
        
        # 其他可疑路径
        ("空字节攻击", "/test.txt%00.jpg", [403, 404], "negative"),
        ("绝对路径", "/etc/passwd", [403, 404], "negative"),
    ]
    
    results = []
    
    for description, path, expected_codes, test_type in test_cases:
        url = f"{base_url}{path}"
        status = "✓" if test_type == "positive" else "✗"
        actual_code = None
        
        try:
            # 构建请求
            request = urllib.request.Request(url)
            
            # 发送请求
            with urllib.request.urlopen(request, timeout=5) as response:
                actual_code = response.status
        except urllib.error.HTTPError as e:
            actual_code = e.code
        except Exception as e:
            actual_code = str(e)
        
        # 检查结果
        if isinstance(actual_code, int):
            if actual_code in expected_codes:
                result = "PASS"
                status = "✓"
            else:
                result = "FAIL"
                status = "✗"
        else:
            # 如果是异常，可能是网络错误
            result = "ERROR"
            status = "⚠"
        
        results.append({
            "description": description,
            "path": path,
            "expected": expected_codes,
            "actual": actual_code,
            "result": result,
            "test_type": test_type
        })
        
        # 打印结果
        print(f"\n{status} {description}")
        print(f"   路径: {path}")
        print(f"   期望状态码: {expected_codes}")
        print(f"   实际状态码: {actual_code}")
        print(f"   结果: {result}")
    
    # 统计结果
    print("\n" + "=" * 60)
    print("测试统计")
    print("=" * 60)
    
    pass_count = sum(1 for r in results if r["result"] == "PASS")
    fail_count = sum(1 for r in results if r["result"] == "FAIL")
    error_count = sum(1 for r in results if r["result"] == "ERROR")
    
    print(f"总计: {len(results)} 个测试用例")
    print(f"通过: {pass_count}")
    print(f"失败: {fail_count}")
    print(f"错误: {error_count}")
    
    if fail_count == 0 and error_count == 0:
        print("\n✓ 所有测试通过! 路径安全防护有效。")
    else:
        print("\n✗ 存在失败的测试用例，请检查。")
        
        # 显示失败的测试
        failed_tests = [r for r in results if r["result"] == "FAIL"]
        if failed_tests:
            print("\n失败的测试用例:")
            for test in failed_tests:
                print(f"  - {test['description']}: 期望 {test['expected']}, 实际 {test['actual']}")
    
    return fail_count == 0


if __name__ == '__main__':
    test_path_security()
