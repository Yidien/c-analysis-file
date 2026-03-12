def read_bin_file(fname):
    """
    读取二进制文件内容
    
    Args:
        fname (str): 文件路径
        
    Returns:
        bytes: 文件的二进制内容
    """
    with open(fname, "rb") as f:
        content = f.read()
    return content


def write_bin_file(fname, data):
    """
    写入二进制文件
    
    Args:
        fname (str): 文件路径
        data (bytes): 要写入的二进制数据
    """
    with open(fname, "wb") as f:
        f.write(data)
    return


def read_bin_file_chunk(fname, chunk_size=1024):
    """
    分块读取大型二进制文件
    
    Args:
        fname (str): 文件路径
        chunk_size (int): 每次读取的字节数，默认1024
        
    Yields:
        bytes: 每次读取的数据块
    """
    with open(fname, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            yield chunk
    return


def append_bin_file(fname, data):
    """
    追加二进制数据到文件末尾
    
    Args:
        fname (str): 文件路径
        data (bytes): 要追加的二进制数据
    """
    with open(fname, "ab") as f:
        f.write(data)
    return


def read_bin_at_offset(fname, offset, length):
    """
    从指定字节偏移位置读取指定字节数
    
    Args:
        fname (str): 文件路径
        offset (int): 起始偏移位置（字节）
        length (int): 要读取的字节数
        
    Returns:
        bytes: 读取的二进制数据
    """
    with open(fname, "rb") as f:
        f.seek(offset)
        data = f.read(length)
    return data


def insert_bin_at_offset(fname, offset, data):
    """
    在指定字节偏移位置插入二进制数据
    
    Args:
        fname (str): 文件路径
        offset (int): 插入位置（字节）
        data (bytes): 要插入的二进制数据
    """
    # 读取原文件
    with open(fname, "rb") as f:
        original_data = f.read()
    
    # 在指定位置插入数据
    new_data = original_data[:offset] + data + original_data[offset:]
    
    # 写入修改后的数据
    with open(fname, "wb") as f:
        f.write(new_data)
    return


def overwrite_bin_at_offset(fname, offset, data):
    """
    在指定字节偏移位置覆盖二进制数据
    
    Args:
        fname (str): 文件路径
        offset (int): 覆盖起始位置（字节）
        data (bytes): 要覆盖的二进制数据
    """
    with open(fname, "r+b") as f:
        f.seek(offset)
        f.write(data)
    return


def demo_binary_io():
    """演示二进制文件读写"""
    # 创建示例二进制文件
    original_data = b"Hello, Binary File!\x00\x01\x02\x03"
    write_bin_file("test_binary.bin", original_data)
    print(f"已写入文件: {original_data}")
    
    # 读取二进制文件
    read_data = read_bin_file("test_binary.bin")
    print(f"读取的文件内容: {read_data}")
    print(f"文件大小: {len(read_data)} 字节")
    
    # 追加数据
    append_data = b"\x04\x05\x06"
    append_bin_file("test_binary.bin", append_data)
    print(f"已追加数据: {append_data}")
    
    # 读取追加后的文件
    final_data = read_bin_file("test_binary.bin")
    print(f"最终文件内容: {final_data}")
    print(f"最终文件大小: {len(final_data)} 字节")
    
    # 演示分块读取
    print("\n分块读取演示 (块大小=10):")
    for i, chunk in enumerate(read_bin_file_chunk("test_binary.bin", chunk_size=10), 1):
        print(f"块 {i}: {chunk}")
    
    # 演示从指定偏移位置读取
    print("\n\n从偏移位置读取演示:")
    data_at_offset = read_bin_at_offset("test_binary.bin", offset=7, length=6)
    print(f"从偏移位置7读取6字节: {data_at_offset}")
    
    # 演示覆盖数据
    print("\n覆盖数据演示:")
    print(f"覆盖前: {read_bin_file('test_binary.bin')}")
    overwrite_bin_at_offset("test_binary.bin", offset=7, data=b"PYTHON")
    print(f"覆盖后: {read_bin_file('test_binary.bin')}")
    
    # 演示插入数据
    print("\n插入数据演示:")
    original_insert = b"ABCDEFGH"
    write_bin_file("test_insert.bin", original_insert)
    print(f"插入前: {read_bin_file('test_insert.bin')}")
    insert_bin_at_offset("test_insert.bin", offset=3, data=b"[X]")
    print(f"插入后: {read_bin_file('test_insert.bin')}")
    return


if __name__ == "__main__":
    demo_binary_io()