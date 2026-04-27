#!/usr/bin/env python3
"""测试路径安全校验逻辑"""

import os
import sys

# 添加当前目录到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# 模拟 _is_path_safe 方法的逻辑
def is_path_safe(base_dir, target_path):
    """
    检查目标路径是否在基础目录内，防止目录遍历攻击
    """
    try:
        # 规范化路径，解析所有的 .. 和 .
        base_dir = os.path.abspath(base_dir)
        target_path = os.path.abspath(target_path)
        
        # 使用 commonpath 检查公共路径，这是最安全的方法
        common_path = os.path.commonpath([base_dir, target_path])
        return common_path == base_dir
    except Exception:
        # 任何异常都视为不安全
        return False


def test_path_security():
    """测试路径安全校验"""
    print("=" * 60)
    print("测试路径安全校验逻辑")
    print("=" * 60)
    
    # 测试用例
    test_cases = [
        # (基础目录, 目标路径, 预期结果)
        ("/data", "/data/file.txt", True),
        ("/data", "/data/subdir/file.txt", True),
        ("/data", "/data", True),
        ("/data", "/data/", True),
        ("/data", "/data_secret", False),  # 这是关键测试用例！
        ("/data", "/data_secret/file.txt", False),
        ("/data", "/other", False),
        ("/data", "/", False),
        ("/data", "/data/../other", False),  # 目录遍历攻击
        ("/data", "/data/./file.txt", True),  # 当前目录引用应该是安全的
    ]
    
    # 在Windows上添加额外的测试用例
    if os.name == 'nt':
        test_cases.extend([
            ("C:\\data", "C:\\data\\file.txt", True),
            ("C:\\data", "C:\\data_secret", False),
            ("C:\\data", "C:\\", False),
        ])
    
    all_passed = True
    for base_dir, target_path, expected in test_cases:
        result = is_path_safe(base_dir, target_path)
        status = "通过" if result == expected else "失败"
        if result != expected:
            all_passed = False
        
        print(f"\n测试用例:")
        print(f"  基础目录: {base_dir}")
        print(f"  目标路径: {target_path}")
        print(f"  预期结果: {'安全' if expected else '不安全'}")
        print(f"  实际结果: {'安全' if result else '不安全'}")
        print(f"  状态: {status}")
        
        # 解释为什么这个结果是预期的
        if base_dir == "/data" and target_path == "/data_secret":
            try:
                common = os.path.commonpath(['/data', '/data_secret'])
                print(f"  说明: os.path.commonpath(['/data', '/data_secret']) = '{common}'")
                print(f"        不等于 '/data'，所以正确地识别为不安全")
            except Exception:
                print(f"  说明: 在Windows系统上，路径格式不同")
    
    print("\n" + "=" * 60)
    if all_passed:
        print("所有测试用例通过！路径安全校验逻辑工作正常。")
    else:
        print("部分测试用例失败！请检查路径安全校验逻辑。")
    print("=" * 60)
    
    return all_passed


if __name__ == '__main__':
    test_path_security()
