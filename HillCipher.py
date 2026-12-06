el1 = input("element matrix 1: ")
el2 = input("element matrix 2: ")
el3 = input("element matrix 3: ")
el4 = input("element matrix 4: ")

Key = [[el1, el2],
       [el3, el4]]

for i in Key:
    for j in i:
        print(j, end=" ")
