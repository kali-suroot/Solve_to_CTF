from math import isqrt

def continued_fraction(numerator, denominator):
    """生成 e/n 的连分数表示"""
    while denominator:
        quotient, remainder = divmod(numerator, denominator)
        yield quotient
        numerator, denominator = denominator, remainder

def convergents(terms):
    """从连分数项生成收敛子 (k, d) 对"""
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for term in terms:
        p0, p1 = p1, term * p1 + p0
        q0, q1 = q1, term * q1 + q0
        yield p1, q1  # p1 对应 k, q1 对应 d

def wiener_attack(n, e):
    """
    对RSA公钥 (n, e) 执行Wiener攻击。
    成功返回 (d, p, q)，失败返回 None。
    """
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        
        phi = (e * d - 1) // k
        sum_pq = n - phi + 1
        discriminant = sum_pq * sum_pq - 4 * n
        
        if discriminant < 0:
            continue
            
        root = isqrt(discriminant)
        # 判别式必须是完全平方数，且 sum_pq 与 root 同奇偶，才能保证 p, q 为整数
        if root * root == discriminant and (sum_pq + root) % 2 == 0:
            p = (sum_pq + root) // 2
            q = (sum_pq - root) // 2
            if p * q == n:
                return d, p, q
    return None

# --- 使用示例 ---
if __name__ == "__main__":
    n = 101991809777553253470276751399264740131157682329252673501792154507006158434432009141995367241962525705950046253400188884658262496534706438791515071885860897552736656899566915731297225817250639873643376310103992170646906557242832893914902053581087502512787303322747780420210884852166586717636559058152544979471
  # 请替换为实际的 n
    e = 46731919563265721307105180410302518676676135509737992912625092976849075262192092549323082367518264378630543338219025744820916471913696072050291990620486581719410354385121760761374229374847695148230596005409978383369740305816082770283909611956355972181848077519920922059268376958811713365106925235218265173085
                  # 请替换为实际的 e (通常 e 会异常大)
    
    result = wiener_attack(n, e)
    if result:
        d, p, q = result
        print(f"[+] 攻击成功!")
        print(f"    d = {d}")
        print(f"    p = {p}")
        print(f"    q = {q}")
        # 若有密文 c，可直接解密: m = pow(c, d, n)
    else:
        print("[-] 攻击失败，该实例可能不符合 Wiener 攻击的条件。")