### BUUCTF-后门查杀

简介：小白的网站被小黑攻击了，并且上传了Webshell，你能帮小白找到这个后门么？(Webshell中的密码(md5)即为答案)。 注意：得到的 flag 请包上 flag{} 提交
附件：html

考点：**D盾，php静态审计**

打开D盾，选择自定义扫描，填写html路径：

<img src="./1.png" alt="1" style="zoom:75%;" />

结果，在`html/include/include.php`发现脏东西：

<img src="./2.png" alt="2" style="zoom:75%;" />

```html/include/include.php
/*===================== 程序配置 =====================*/

//echo encode_pass('angel');exit;
// 如果需要密码验证,请修改登陆密码,留空为不需要验证
$pass  = '6ac45fb83b3bc355c024f5034b947dd3'; //angel
```

**flag{6ac45fb83b3bc355c024f5034b947dd3}**