Sm3算法代码
头文件：
sm3.h
#pragma once
#ifndef SM3_H
#define SM3_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// SM3标准初始向量IV
#define SM3_IV                                                              \
    {                                                                         \
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,                      \
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e                       \
    }

// 轮常量定义
#define T1 0x79cc4519  // 1-16轮
#define T2 0x7a879d8a  // 17-64轮

// 函数接口：计算字节流的SM3哈希
void sm3_hash(const uint8_t* input, size_t len, uint8_t* output);

#endif // SM3_H
--------------------------------------------------------------------
源文件中的测试代码：
main.c 
#include "sm3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 打印哈希值（32字节转64位十六进制）
static void print_hash(const uint8_t* hash) {
    for (int i = 0; i < 32; i++) {
        printf("%02x", hash[i]);
    }
    printf("\n");
}

int main() {
    char input[1024];
    uint8_t hash[32];

    printf("请输入字符串: ");
    // 读取键盘输入（支持空格，以Enter结束）
    if (fgets(input, sizeof(input), stdin) == NULL) {
        printf("输入错误\n");
        return 1;
    }

    // 去除输入末尾的换行符
    size_t len = strlen(input);
    if (len > 0 && input[len - 1] == '\n') {
        input[len - 1] = '\0';
        len--;
    }

    // 计算SM3哈希
    sm3_hash((const uint8_t*)input, len, hash);

    // 输出结果
    printf("SM3哈希值: ");
    print_hash(hash);

    return 0;
}
--------------------------------------------------------------------
源文件中的主代码：
sm3.h
#include "sm3.h"
#include <stdio.h>
#include <stdint.h>
#include <assert.h>

// 循环左移
static uint32_t rotate_left(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

// 置换函数P0
static uint32_t P0(uint32_t x) {
    return x ^ rotate_left(x, 9) ^ rotate_left(x, 17);
}

// 置换函数P1
static uint32_t P1(uint32_t x) {
    return x ^ rotate_left(x, 15) ^ rotate_left(x, 23);
}

// 布尔函数FF1 (1-16轮)
static uint32_t FF1(uint32_t x, uint32_t y, uint32_t z) {
    return x ^ y ^ z;
}

// 布尔函数FF2 (17-64轮)
static uint32_t FF2(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) | (x & z) | (y & z);
}

// 布尔函数GG1 (1-16轮)
static uint32_t GG1(uint32_t x, uint32_t y, uint32_t z) {
    return x ^ y ^ z;
}

// 布尔函数GG2 (17-64轮)
static uint32_t GG2(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) | ((~x) & z);
}

// 消息填充模块（严格遵循标准）
static uint8_t* padding(const uint8_t* input, size_t len, size_t* padded_len) {
    size_t bit_len = len * 8;                  // 原始长度（bit）
    size_t pad_zero_bits = (448 - (bit_len + 1) % 512 + 512) % 512;  // 填充0的位数
    *padded_len = len + 1 + pad_zero_bits / 8 + 8;  // 总长度（字节）

    uint8_t* padded = (uint8_t*)malloc(*padded_len);
    if (!padded) return NULL;

    memcpy(padded, input, len);        // 复制原始数据
    padded[len] = 0x80;                // 填充1个"1"bit
    memset(padded + len + 1, 0, pad_zero_bits / 8);  // 填充0

    // 填充原始长度（64bit大端序）
    for (int i = 0; i < 8; i++) {
        padded[*padded_len - 8 + i] = (uint8_t)((bit_len >> (8 * (7 - i))) & 0xFF);
    }

    return padded;
}

// 压缩函数模块
static void compress(uint32_t* iv, const uint8_t* block) {
    uint32_t W[68], W1[64];  // 扩展字
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t SS1, SS2, TT1, TT2;

    // 初始化链接变量
    A = iv[0], B = iv[1], C = iv[2], D = iv[3];
    E = iv[4], F = iv[5], G = iv[6], H = iv[7];

    // 分组扩展：W[0-15]
    for (int i = 0; i < 16; i++) {
        W[i] = (uint32_t)((block[4 * i] << 24) | (block[4 * i + 1] << 16) |
            (block[4 * i + 2] << 8) | block[4 * i + 3]);
    }

    // 分组扩展：W[16-67]
    for (int j = 16; j < 68; j++) {
        W[j] = P1(W[j - 16] ^ W[j - 9] ^ rotate_left(W[j - 3], 15)) ^
            rotate_left(W[j - 13], 7) ^ W[j - 6];
    }

    // 分组扩展：W'[0-63]
    for (int j = 0; j < 64; j++) {
        W1[j] = W[j] ^ W[j + 4];
    }

    // 64轮迭代（严格按标准实现）
    for (int j = 0; j < 64; j++) {
        uint32_t T = (j < 16) ? T1 : T2;

        // 计算SS1和SS2
        SS1 = rotate_left(rotate_left(A, 12) + E + rotate_left(T, j % 32), 7);
        SS2 = SS1 ^ rotate_left(A, 12);

        // 计算TT1和TT2（分阶段使用不同布尔函数）
        if (j < 16) {
            TT1 = FF1(A, B, C) + D + SS2 + W1[j];
            TT2 = GG1(E, F, G) + H + SS1 + W[j];
        }
        else {
            TT1 = FF2(A, B, C) + D + SS2 + W1[j];
            TT2 = GG2(E, F, G) + H + SS1 + W[j];
        }

        // 更新链接变量
        D = C;
        C = rotate_left(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = rotate_left(F, 19);
        F = E;
        E = P0(TT2);
    }

    // 与初始IV异或，更新IV
    iv[0] ^= A;
    iv[1] ^= B;
    iv[2] ^= C;
    iv[3] ^= D;
    iv[4] ^= E;
    iv[5] ^= F;
    iv[6] ^= G;
    iv[7] ^= H;
}

// 计算字节流哈希（接口实现）
void sm3_hash(const uint8_t* input, size_t len, uint8_t* output) {
    uint32_t iv[8] = SM3_IV;  // 初始向量
    size_t padded_len;
    uint8_t* padded = padding(input, len, &padded_len);
    if (!padded) return;

    // 分组处理（512bit=64字节每组）
    for (size_t i = 0; i < padded_len; i += 64) {
        if ((padded_len - i) < 64) {
            // 处理不完整分组的情况
            break;
        }
        compress(iv, padded + i);
    }

    // 转换最终IV为32字节哈希值（大端序）
    for (int i = 0; i < 8; i++) {
        output[4 * i] = (uint8_t)((iv[i] >> 24) & 0xFF);
        output[4 * i + 1] = (uint8_t)((iv[i] >> 16) & 0xFF);
        output[4 * i + 2] = (uint8_t)((iv[i] >> 8) & 0xFF);
        output[4 * i + 3] = (uint8_t)(iv[i] & 0xFF);
    }

    free(padded);
}
