import struct
from bin_file_operation import *


# def unpack_byte(content, format_type):
#     return struct.unpack(format_type, content)[0]

def calculate_member_offset(struct_mem_dic):
    offset = 0
    for member_name, member_info in struct_mem_dic.items():
        struct_mem_dic[member_name].insert(0, offset)
        offset += member_info[1] * member_info[2]
    return offset


def get_content_member(target_struct, name):
        member_info = target_struct.struct_dic[name]
        member_offset = member_info[0]
        member_size = member_info[1]
        member_num = member_info[2]

        config_type = {0: '', 1:'<B', 2:'<H', 4:'<I', 8:'<Q'}
        member_type = config_type[member_size]
        if member_type == '':
            return []

        ret = []
        for _ in range(member_num):
            member = struct.unpack(
                member_type,
                target_struct.content[member_offset:(member_offset + member_size)])[0]
            ret.append(member)
        return ret


def generate_text_content(target_struct):
    ret = ''
    for member_name in target_struct.struct_dic:
        member_list = target_struct.get_struct_member(member_name)
        ret += f'{member_name}: '
        for member in member_list:
            ret += f'{hex(member)}'
        ret += f'   {target_struct.struct_dic[member_name][3]} \n'
    return ret


def hex_to_ascii(hex_str, model):
    ascii_bytes = hex_str.to_bytes((hex_str.bit_length() + 7) // 8, model)
    return ascii_bytes.decode('ascii')


class DOSHead:
    def __init__(self, content):
        self.content = content
        self.struct_dic = {
            'e_magic': [2, 1, '魔术数字'],
            'e_cblp': [2, 1, '文件最后页的字节数'],
            'e_cp': [2, 1, '文件页数'],
            'e_crlc': [2, 1, '重定位项个数'],
            'e_cparhdr': [2, 1, '头部尺寸，以段落为单位'],
            'e_minalloc': [2, 1, '所需的最小附加段'],
            'e_maxalloc': [2, 1, '所需的最大附加段'],
            'e_ss': [2, 1, '初始SS值（堆栈段）'],
            'e_sp': [2, 1, '初始SP值（堆栈指针）'],
            'e_csum': [2, 1, '校验和'],
            'e_ip': [2, 1, '初始IP值（指令指针）'],
            'e_cs': [2, 1, '初始CS值（代码段）'],
            'e_lfarlc': [2, 1, '重定位表的文件地址'],
            'e_ovno': [2, 1, '覆盖号'],
            'e_res': [2, 4, '保留字，4个WORD'],
            'e_omid': [2, 1, 'OEM标识符'],
            'e_oeminfo': [2, 1, 'OEM信息'],
            'e_res2': [2, 10, '保留字，10个WORD'],
            'e_lfanew': [4, 1, 'PE头文件偏移地址（关键字段）']
        }

        # print(self.update_member_offset())
        self.size = self.update_member_offset()
        return

    def update_member_offset(self):
        return calculate_member_offset(self.struct_dic)

    def get_struct_member(self, name):
        return get_content_member(self, name)

    '''
    def get_magic(self):
        return struct.unpack('<H', self.content[:2])

    def get_cblp(self):
        return struct.unpack('<H', self.content[2:4])

    def get_cp(self):
        return struct.unpack('<H', self.content[4:6])

    def get_crlc(self):
        return struct.unpack('<H', self.content[6:8])

    def get_cparhdr(self):
        return struct.unpack('<H', self.content[8:10])

    def get_minalloc(self):
        return struct.unpack('<H', self.content[10:12])

    def get_maxalloc(self):
        return struct.unpack('<H', self.content[12:14])

    def get_ss(self):
        return struct.unpack('<H', self.content[14:16])
    '''

    def __str__(self):
        base_str = hex_to_ascii(self.get_struct_member('e_magic')[0], 'little') + '\n'
        base_str += generate_text_content(self)
        return base_str


class Signature:
    def __init__(self, content):
        self.content = content
        self.struct_dic = {
            'signature': [0, 4, 1, 'PE签名']
        }

        self.size = 4
        return

    def get_struct_member(self, name):
        return get_content_member(self, name)

    def __str__(self):
        base_str = hex_to_ascii(self.get_struct_member('signature')[0], 'little') + '\n'
        base_str += generate_text_content(self)
        return base_str


class ImageFileHeader:
    def __init__(self, content):
        self.content = content
        self.struct_dic = {
            'Machine': [2, 1, 'CPU架构'],
            'NumberOfSections': [2, 1, '节区数量'],
            'TimeDateStamp': [4, 1, '文件创建时间戳'],
            'PointerToSymbolTable': [4, 1, 'COFF符号表偏移'],
            'NumberOfSymbols': [4, 1, 'COFF符号数量'],
            'SizeOfOptionalHeader': [2, 1, '可选头大小'],
            'Characteristics': [2, 1, '文件属性标志']
        }

        # print(self.update_member_offset())
        self.size = self.update_member_offset()
        return

    def update_member_offset(self):
        return calculate_member_offset(self.struct_dic)

    def get_struct_member(self, name):
        return get_content_member(self, name)

    def __str__(self):
        return generate_text_content(self)


class ImageOptionalHeader:
    def __init__(self, content):
        self.content = content
        self.magic = struct.unpack('<H', self.content[:2])[0]
        self.size = len(content)

        if self.magic == 0x10b:
            self.is_32bit = True
        elif self.magic == 0x20b:
            self.is_32bit = False
        else:
            print('error magic')
            return

        self.struct_dic = {
            'Magic': [2, 1, '标识32/64位'],
            'MajorLinkerVersion': [1, 1, '链接器版本'],
            'MinorLinkerVersion': [1, 1, '链接器次版本号'],
            'SizeOfCode': [4, 1, '代码节大小'],
            'SizeOfInitializedData': [4, 1, '已初始化数据大小'],
            'SizeOfUninitializedData': [4, 1, '未初始化数据大小'],
            'AddressOfEntryPoint': [4, 1, '入口点RVA'],
            'BaseOfCode': [4, 1, '代码节起始RVA'],
            'BaseOfData': [4 if self.is_32bit else 0, 1, '数据节起始RVA（仅32位）'],
            'ImageBase': [4 if self.is_32bit else 8, 1, '首选加载基址'],
            'SectionAlignment': [4, 1, '内存中对齐粒度'],
            'FileAlignment': [4, 1, '文件中对齐粒度'],
            'MajorOperatingSystemVersion': [2, 1, '所需OS版本'],
            'MinorOperatingSystemVersion': [2, 1, '次版本号'],
            'MajorImageVersion': [2, 1, '镜像主版本'],
            'MinorImageVersion': [2, 1, '镜像次版本'],
            'MajorSubsystemVersion': [2, 1, '子系统主版本'],
            'MinorSubsystemVersion': [2, 1, '子系统次版本'],
            'Win32VersionValue': [4, 1, '保留，通常为0'],
            'SizeOfImage': [4, 1, '内存中镜像总大小'],
            'SizeOfHeaders': [4, 1, '所有头+节表的总大小'],
            'CheckSum': [4, 1, '校验和'],
            'Subsystem': [2, 1, '子系统类型（如GUI、CUI）'],
            'DllCharacteristics': [2, 1, 'DLL特性标志'],
            'SizeOfStackReserve': [4 if self.is_32bit else 8, 1, '栈保留大小'],
            'SizeOfStackCommit': [4 if self.is_32bit else 8, 1, '栈提交大小'],
            'SizeOfHeapReserve': [4 if self.is_32bit else 8, 1, '堆保留大小'],
            'SizeOfHeapCommit': [4 if self.is_32bit else 8, 1, '堆提交大小'],
            'LoaderFlags': [4, 1, '	加载器标志（通常为0）'],
            'NumberOfRvaAndSizes': [4, 1, '数据目录项数量（通常为16）']
        }

        self.offset_data_directory = self.update_member_offset()
        self.num_data_directory = self.get_struct_member('NumberOfRvaAndSizes')[0]
        self.struct_data_directory_dic = {
            'Export': [0, '导出表'],
            'ImportTable': [1, '导入表'],
            'ResourceTable': [2, '资源'],
            'ExceptionTable': [3, '异常处理表'],
            'CertificateTable': [4, '证书表'],
            'BaseRelocationTable': [5, '基址重定位表'],
            'Debug': [6, '调试信息'],
            'Architecture': [7, '保留，特定架构数据'],
            'GlobalPtr': [8, '全局指针寄存器值'],
            'TLSTable': [9, '线程局部存储表'],
            'LoadConfigTable': [10, '加载配置结构'],
            'BoundImport': [11, '绑定导入表'],
            'IAT': [12, '导入地址表'],
            'DelayImportDescriptor': [13, '延迟导入表'],
            'CLRRuntimeHeader': [14, 'COM运行时描述符'],
            'Other': [15, '保留']
        }
        return

    def update_member_offset(self):
        return calculate_member_offset(self.struct_dic)

    def get_struct_member(self, name):
        return get_content_member(self, name)

    def get_data_directory(self, name):
        data_dir_info = self.struct_data_directory_dic[name]
        if data_dir_info[0] >= self.num_data_directory:
            print('超出范围')
            return None, None, None

        offset = self.offset_data_directory + (data_dir_info[0] << 3)
        rva = struct.unpack('<I', self.content[offset:offset+4])[0]
        size = struct.unpack('<I', self.content[offset+4:offset+8])[0]
        return rva, size, data_dir_info[1]

    def __str__(self):
        base_str = generate_text_content(self) + '\n'
        for data_dir_name in self.struct_data_directory_dic:
            rva, size, comment = self.get_data_directory(data_dir_name)
            base_str += f'{data_dir_name}: {hex(rva)}   {hex(size)}   {comment}\n'
        return base_str


class PEHead:
    def __init__(self, content):
        self.signature = Signature(content[:4])
        self.image_file_header = ImageFileHeader(content[4:24])
        size_opt_header = self.image_file_header. \
                                   get_struct_member('SizeOfOptionalHeader')[0]
        self.image_optional_header = ImageOptionalHeader(content[24:24+size_opt_header])

        '''
        self.struct_dic = {
            'Signature': signature,
            'IMAGE_FILE_HEADER': image_file_header,
            'IMAGE_OPTIONAL_HEADER': image_optional_header
        }
        '''
        self.size = self.signature.size + self.image_file_header.size + self.image_optional_header.size
        return

    def __str__(self):
        return f'{str(self.signature)}\n{str(self.image_file_header)}\n{str(self.image_optional_header)}\n'


class SectionMember:
    def __init__(self, content):
        self.content = content
        self.struct_dic = {
            'Name': [8, 1, '节名'],
            'Misc': [4, 1, 'VirtualSize/PhysicalAddress 对于可执行文件，通常使用 VirtualSize'],
            'VirtualAddress': [4, 1, '相对虚拟地址'],
            'SizeOfRawData': [4, 1, '磁盘中的大小'],
            'PointerToRawData': [4, 1, '磁盘中的偏移'],
            'PointerToRelocations': [4, 1, '重定位偏移'],
            'PointerToLinenumbers': [4, 1, '行号表偏移'],
            'NumberOfRelocations': [2, 1, '重定位项数目'],
            'NumberOfLinenumbers': [2, 1, '行号项数目'],
            'Characteristics': [4, 1, '节属性']
        }

        self.size = self.update_member_offset()
        return

    def update_member_offset(self):
        return calculate_member_offset(self.struct_dic)

    def get_struct_member(self, name):
        return get_content_member(self, name)

    def get_section_char(self):
        ret = []
        char_list = [
            {'name': 'IMAGE_SCN_CNT_CODE', 'bit': 6, 'comment': '节中包含可执行代码'},
            {'name': 'IMAGE_SCN_CNT_INITIALIZED_DATA', 'bit': 7, 'comment': '节中包含已初始化的数据'},
            {'name': 'IMAGE_SCN_CNT_UNINITIALIZED_DATA', 'bit': 8, 'comment': '节中包含未初始化的数据'},
            {'name': 'IMAGE_SCN_MEM_DISCARDABLE', 'bit': 26, 'comment': '该节的内容可以被丢弃。一旦完成加载，进程就不再需要它（例如重定位节.reloc），从而节省内存'},
            {'name': 'IMAGE_SCN_MEM_NOT_CACHED', 'bit': 27, 'comment': '该节的内存页不会被缓存，常用于硬件设备通信'},
            {'name': 'IMAGE_SCN_MEM_NOT_PAGED', 'bit': 28, 'comment': '该节的内存页不允许被交换到磁盘上的页面文件中，必须常驻物理内存'},
            {'name': 'IMAGE_SCN_MEM_SHARED', 'bit': 29, 'comment': '该节在多个进程间共享内存。通常用于DLL的数据节'},
            {'name': 'IMAGE_SCN_MEM_EXECUTE', 'bit': 30, 'comment': '该节在内存中可以被执行'},
            {'name': 'IMAGE_SCN_MEM_READ', 'bit': 31, 'comment': '该节在内存中可读。这是一个非常基础的属性，几乎总是被设置'},
            {'name': 'IMAGE_SCN_MEM_WRITE', 'bit': 32, 'comment': '该节在内存中可写'}
        ]

        cnt = 1
        char = self.get_struct_member('Characteristics')[0]
        for char_info in char_list:
            char_bit = char_info['bit']

            char = char >> (char_bit-cnt)
            cnt = char_bit
            if char & 0x1:
                ret.append(char_info)
        return ret

    def __str__(self):
        base_str = hex_to_ascii(self.get_struct_member('Name')[0], 'little')
        base_str += '\n' + generate_text_content(self) + '\n'
        for char in self.get_section_char():
            base_str += f'{char['name']}   {char['comment']}\n'
        return base_str


def analysis_dos_hear(fname):
    content = read_bin_at_offset(fname, 0, 64)
    dos_hear = DOSHead(content)
    print(dos_hear)

    e_lfanew = dos_hear.get_struct_member('e_lfanew')[0]
    print(e_lfanew)

    content = read_bin_at_offset(fname, e_lfanew, 300)
    pe_head = PEHead(content)
    print(pe_head)
    # print(hex(struct.unpack('<H', content[:2])[0]))

    section_member_list = []
    seciton_offset = e_lfanew+pe_head.size
    section_num = pe_head.image_file_header.get_struct_member('NumberOfSections')[0]
    for _ in range(section_num):
        content = read_bin_at_offset(fname, seciton_offset, 40)
        section_member_list.append(SectionMember(content))
        seciton_offset += 40

    for _ in range(section_num):
        print(section_member_list[_])

    return


def demo_main():
    analysis_dos_hear('base.exe')
    # content = read_bin_at_offset('base.exe', 0, 64)
    # print(read_bin_at_offset('base.exe', int('b8', 16), 20))
    return


if __name__ == "__main__":
    demo_main()
