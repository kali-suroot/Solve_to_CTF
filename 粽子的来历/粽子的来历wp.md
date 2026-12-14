## BUUCTF-misc__粽子的来历

题目：粽子的来历

介绍：曹操的私生子曹小明因为爸爸活着的时候得罪太多人，怕死后被抄家，所以把财富保存在一个谁也不知道的地方。曹小明比较喜欢屈原，于是把地点藏在他的诗中。三千年后，小明破译了这个密码，然而却因为担心世界因此掀起战争又亲手封印了这个财富并仿造当年曹小明设下四个可疑文件，找到小明喜欢的DBAPP标记，重现战国辉煌。(答案为正确值(不包括数字之间的空格)的小写32位md5值) 注意：得到的 flag 请包上 flag{} 提交。

附件是四个doc。

<img src="./1.png" alt="1" style="zoom:75%;" />

考点：**010查找关键字，修复doc，doc行间距。**

解题过程：

1.随意打开一个文档，发现已损坏。

<img src="./2.png" alt="2" style="zoom:75%;" />

遂使用010进行查看与修复。

A、B、C、D四个文档在相同位置留有不同的话：

都是`Icomeform...`格式：

<img src="./3.png" alt="3" style="zoom:75%;" />

```
我是A.doc		IComeFromAlibaba
我是B.doc		IComeFromQihooDP
我是C.doc		IComeFromDbappah
我是D.doc		IComeFromWindows
```

根据题目介绍，**小明喜欢DBAPP标记**确定`我是C.doc`里藏着信息。

2.修复`我是C.doc`：把相应的`IComeFromDbappah`的十六进制统一改成`ff`就行。

使用word打开，发现是《离骚》：

```
帝高阳之苗裔兮，朕皇考曰伯庸。
摄提贞于孟陬兮，惟庚寅吾以降。
皇览揆余初度兮，肇锡余以嘉名：
名余曰正则兮，字余曰灵均。
纷吾既有此内美兮，又重之以修能。
扈江离与辟芷兮，纫秋兰以为佩。
汨余若将不及兮，恐年岁之不吾与。
朝搴阰之木兰兮，夕揽洲之宿莽。
日月忽其不淹兮，春与秋其代序。
唯草木之零落兮，恐美人之迟暮。
不抚壮而弃秽兮，何不改乎此度?
乘骐骥以驰骋兮，来吾道夫先路！
```

<img src="./4.png" alt="4" style="zoom:75%;" />

欸，似乎间距不对？看看：

方法一：使用“显示格式”面板（Shift + F1），一键对比；

方法二：使用VB宏命令。笔者采用第二种。

a）不简洁版：

```vb
Sub CheckLineSpacing()
    Dim para As Paragraph
    Dim result As String
    Dim ruleValue As Long
    For Each para In ActiveDocument.Paragraphs
        ruleValue = para.Format.LineSpacingRule        
        Select Case ruleValue
            Case wdLineSpace1pt5   ' 值为 1
                result = "1"
            Case wdLineSpaceSingle ' 值为 0
                result = "0"
            Case Else
                ' 其他行距类型，输出原始枚举值以便识别
                result = "其他(" & ruleValue & ")"
        End Select        
        ' 在立即窗口输出段落序号、映射值和文本预览
        Debug.Print "段落 " & para.Range.Start & ": 行距代码=" & result & _
                    ", 文本=" & Left(para.Range.Text, 20)
    Next para
    MsgBox "检查完成，请查看“立即窗口”(Ctrl+G) 的输出。"
End Sub
```

b）简洁版：

```
Sub Print01()
    Dim p As Paragraph, s As String
    For Each p In ActiveDocument.Paragraphs
        Select Case p.Format.LineSpacingRule
            Case wdLineSpace1pt5: s = s & "1"
            Case wdLineSpaceSingle: s = s & "0"
        End Select
    Next
    Debug.Print s
End Sub
```

<img src="./5.png" alt="4" style="zoom:75%;" />

最后得到的结果是`1001001000010`

去掉最后一位，md5编码，包上flag{}头。

**flag{d473ee3def34bd022f8e5233036b3345}**